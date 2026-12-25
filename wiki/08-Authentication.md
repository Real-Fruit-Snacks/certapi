# 8. Authentication

certapi supports the full authentication story for enterprise Windows APIs (application programming
interfaces). This chapter covers every
type. (Client-certificate / mTLS — mutual Transport Layer Security — is separate — see
[Certificates & mTLS](06-Certificates-and-mTLS.md)
— and composes with everything here.)

For a one-off request, `certapi send` has a flag for each type. A saved request carries its own auth,
and `certapi run` applies it: importing a Postman, Insomnia, or Bruno collection brings it across, and
in a [folder workspace](32-Git-Workspaces-and-Cassettes.md#the-request-file) you set it with
`# @certapi.auth.type` and the lines beside it. The type names below in `code` are the ones that file
uses.

## Auto (captured token) — the default

Saved as `Auto`. Call a login endpoint and certapi spots the bearer token in the response — `access_token`, `id_token`,
`token`, `accessToken`, or `jwt` in the JSON (JavaScript Object Notation) body (top level or under
`data`/`result`), or an
`X-Auth-Token` / `X-Access-Token` header. It **captures** the token, scopes it to that exact website
(scheme + host + port), and attaches it automatically to later requests there. No copy-paste.

`certapi send` and `certapi run` print a note when they capture or use a token; `--no-auto-token`
turns it off. `certapi token inspect https://api.example.com` decodes the token saved for a site, when
it is a JWT (JSON Web Token). See [Capturing Values](12-Capturing-Values.md).

## None

Saved as `None`. Never sends auth for the request, even if a token exists for the site.

## Bearer token

Saved as `Bearer`. Sends `Authorization: Bearer <token>`. Give the token itself, or a variable that
holds it, such as `{{token}}`:

```powershell
certapi send https://api.example.com/x --bearer "eyJhbGci..."
```

## Basic

Saved as `Basic`. Sends `Authorization: Basic <base64(user:pass)>`:

```powershell
certapi send https://api.example.com/x --basic "alice:secret"
```

## Windows Integrated Auth (Negotiate / NTLM)

For internal sites that authenticate with your **Windows identity** (IIS (Internet Information
Services)-hosted APIs, SharePoint,
intranet services). Saved as `Windows`. There are two ways to use it:

- **Your signed-in Windows account** (default) — single sign-on with your logged-in credentials, no
  password typed.
- **Another account** — an explicit `DOMAIN\user` and password.

The handler negotiates **Kerberos** (if the target has an SPN — service principal name — and you're
domain-joined) or falls back
to **NTLM** (NT LAN Manager) automatically. These credentials answer only a Negotiate or NTLM
challenge, never Basic or Digest:

```powershell
# single sign-on with your account
certapi send https://intranet.corp/api/me --windows-auth      # aliases: --ntlm, --negotiate

# explicit credentials
certapi send https://intranet.corp/api/me --windows-user "CORP\me" --windows-password "..."
```

Saved requests carry Windows auth through `certapi run`. You can try your setup against the mock
server's [`/windows-auth` route](18-Mock-Server.md).

## Digest

For a server that challenges with `WWW-Authenticate: Digest` (RFC 7616 — MD5 or SHA-256,
`qop=auth`). Saved as `Digest`. Give the user name and password: certapi answers the challenge, so
the password itself never travels. Only the request's own scheme, host and port are answered, and a
Basic challenge is never answered with these credentials. In curl's spelling:

```powershell
certapi send https://camera.local/api/status --digest -u "admin:secret"
```

## AWS Signature v4

Signs each send with **AWS Signature Version 4** — API Gateway with IAM auth, Lambda function URLs,
OpenSearch, S3 or any AWS API. Saved as `AwsSigV4`. Give the access key id and secret; in a saved
request the **scope** is `region/service` (`eu-west-1/execute-api`), and left out it is read from an
`*.amazonaws.com` host. For temporary credentials (STS, an assumed role, SSO) add the session token
as an `X-Amz-Security-Token` header: it is signed with the rest. The signature covers the method,
path, query, `Host`, `Content-Type`, every `X-Amz-*` header and the body exactly as sent, and only
the origin you named is signed — a redirect elsewhere goes unsigned. In curl's spelling:

```powershell
# the key from the command line
certapi send https://abc123.execute-api.eu-west-1.amazonaws.com/prod/items --aws-sigv4 "aws:amz" -u "AKIA…:secret"

# from AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN, with the scope spelled out
certapi send https://api.internal.example/items --aws-sigv4 "aws:amz:us-east-1:execute-api"
```

## HMAC signature

For APIs that sign each request with a shared secret. Saved as `Hmac`. `--hmac` gives the secret, and
there are three schemes:

- **A template** (`--hmac-sign`) — you describe what is signed, for the in-house and vendor schemes
  that each do it their own way. `--hmac-sign` is the string to sign, built from placeholders —
  `{method}`, `{path}`, `{sortedQuery}`, `{timestamp}`, `{nonce}`, `{bodySha256}`, `{header:Name}` and
  more (`certapi send --help` lists them all); `--hmac-header` is where the signature goes
  (`Authorization: HMAC {keyId}:{signature}`); `--hmac-encoding` is `hex`, `base64` or `base64url`;
  `--hmac-set` sends another header, filled before signing so the template can sign it
  (`X-Timestamp: {timestamp}`); `--hmac-alg` is `sha256` (or `sha384`, `sha512`, `sha1`). One clock
  and one nonce serve the whole send, so a timestamp header and the signed timestamp always agree.
- **HTTP Message Signatures** (`--http-signature rfc9421`) — the IETF standard with `hmac-sha256`:
  `Signature-Input` and `Signature` headers, and a `Content-Digest` when there is a body.
  `--hmac-components` lists the components covered (`@method @authority @path content-digest`); left
  out, a sensible default is used.
- **HTTP Signatures** (`--http-signature cavage`) — the
  `Signature: keyId=…,algorithm=…,headers=…,signature=…` header many APIs adopted before the RFC, with
  `Date` and `Digest` added when covered.

Every send is signed afresh, retries and same-origin redirects included; a redirect to another
origin goes unsigned. An unknown placeholder or a covered header the request lacks stops the send
with the reason, before anything goes out:

```powershell
# a template: method, path, timestamp and body hash, base64, in Authorization
certapi send https://api.example.com/orders -d '{"id":1}' --hmac "{{hmacSecret}}" --hmac-key-id client-7 `
  --hmac-sign "{method}\n{path}\n{header:X-Timestamp}\n{bodySha256}" --hmac-set "X-Timestamp: {timestamp}" `
  --hmac-header "Authorization: HMAC {keyId}:{signature}" --hmac-encoding base64

# RFC 9421
certapi send https://api.example.com/orders -d '{"id":1}' --hmac "{{hmacSecret}}" --hmac-key-id key-1 --http-signature rfc9421
```

In Windows PowerShell 5.1, write the body as `'{\"id\":1}'`; see
[Troubleshooting](23-Troubleshooting.md#json-arrives-without-its-double-quotes).

Postman's `awsv4` and `digest` auth, Insomnia's `iam` and `digest`, and Bruno's `awsv4`, `digest`
and `ntlm` import as these types.

## OAuth 2.0

`certapi token` fetches an OAuth token. Supported grants:

| Grant | Option | Use |
|---|---|---|
| **Client credentials** | (the default) | Machine-to-machine (client id + secret) |
| **Password** | `--grant password` | Resource-owner password (username + password) |
| **Refresh token** | `--grant refresh` | Exchange a refresh token for a new access token |
| **Authorization code** | `--grant code` | Interactive — opens your browser, catches the redirect on a loopback port, with **PKCE** (Proof Key for Code Exchange) |
| **Device code** | `--grant device` | Interactive, for a machine with no browser |

It sends client credentials in the body (`client_secret_post`) or, with `--client-auth basic`, as a
Basic header (`client_secret_basic`), and the **token endpoint itself can require mTLS**. `basic`
percent-encodes special characters in the id and the secret, as RFC 6749 asks; for a server that expects
them as they are, use `--client-auth basic-raw`. It prints the token; `--save --for <api-url>` also stores it for the API's host, so later requests there attach
it:

```powershell
# client credentials, print the token
certapi token --token-url https://auth.example.com/token --client-id app --client-secret s3cret --scope "api.read"

# fetch and store it, then send — the token attaches automatically
certapi token --token-url https://auth.example.com/token --client-id app --client-secret s3cret `
  --save --for https://api.example.com
certapi send https://api.example.com/orders
```

`--param k=v` adds a form parameter, such as an audience. `--json` prints the full result, with the
refresh token and expiry.

**The certificate as the client credential.** Many identity providers let a confidential client
prove itself with its certificate instead of a shared secret, and `certapi token` does both forms:

```powershell
# private_key_jwt (RFC 7523): a JWT signed by the certificate's key — Entra ID "certificate credentials"
certapi token --token-url https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token `
  --client-id <app-id> --client-auth private_key_jwt --cert "CN=svc-orders" --scope "api://orders/.default"

# tls_client_auth (RFC 8705): the mutual-TLS handshake is the authentication
certapi token --token-url https://idp.corp/oauth2/token --client-id orders-svc --client-auth tls_client_auth --cert "CN=svc-orders"
```

There is no `--client-secret` with either, and none to leak. A token the server binds to the
certificate (RFC 8705, a `cnf.x5t#S256` claim in a JWT access token) is reported as bound or not, so
you know it will only be accepted over a connection presenting the same certificate.

**Browser sign-in from the command line.** `--grant code` runs the authorization-code grant with
PKCE: it opens your browser at the sign-in page, catches the redirect on a loopback port, and
exchanges the code. Any other request to that port is answered with 404, and the wait goes on.

```powershell
certapi token --grant code --authorize-url https://idp.example.com/authorize --token-url https://idp.example.com/token `
  --client-id cli-app --scope "openid api.read" --save --for https://api.example.com
```

`--no-browser` prints the URL instead (open it on the same machine, which must receive the
redirect), and `--redirect-port` fixes the port for a provider that needs the exact redirect URI
registered. For a machine with no browser at all, use the **device-code flow** (RFC 8628), which was
designed for exactly that machine:

```powershell
certapi token --grant device --device-url https://auth.example.com/device --token-url https://auth.example.com/token `
  --client-id app --scope "api.read" --save --for https://api.example.com
```

It prints a verification URL and a short code, then polls until you approve the sign-in from a
browser anywhere — your phone included. `Ctrl+C` abandons it; the server's polling interval and
expiry are honored, including the `slow_down` back-off. See the
[CLI Reference](21-CLI-Reference.md#token).

## Reusing a web login

When a site authenticates through a web page rather than an API call, the session ends up in cookies
or in a token minted by JavaScript. [Session Capture](26-Session-Capture.md) shows the ways to log in
once and reuse the result.

## How they compose

- **Client certificate (mTLS)** is orthogonal — it authenticates the TLS connection and works
  alongside any of the above.
- An **explicit** `Authorization` (Bearer/Basic, or one you set as a header) suppresses the automatic
  captured-token attach for that request.

Next: [Environments & Variables](09-Environments-and-Variables.md).
