# 19. Local Gateway (`serve`)

Some apps and tools can't present a client certificate — a browser tab, a quick script, a legacy
utility. The **local gateway** bridges that: it listens on a local port and forwards requests to
certificate-protected sites **with your client certificate attached**. The calling app just talks
plain HTTP (Hypertext Transfer Protocol) to `127.0.0.1`.

## Start a gateway

```powershell
certapi serve https://internal-api.example.com --port 8443 --cert "CN=My Client"
```

Now point any tool at `http://127.0.0.1:8443/...` and it reaches the upstream protected by mTLS
(mutual Transport Layer Security):

```powershell
curl http://127.0.0.1:8443/api/orders            # curl needs no cert
# or set an app's base URL to http://127.0.0.1:8443
```

The gateway answers **loopback callers only** unless you ask otherwise with `--listen`
([below](#add-a-shared-secret-share-the-gateway)).

## Many sites on one gateway

A restricted network is rarely one site: the work is a login host, a few APIs, an intranet portal and
whatever each of them redirects to. One gateway fronts all of them. Give each site a name:

```powershell
certapi serve --port 8819 --cert "CN=matt" --browser `
    --upstream api=https://api.corp `
    --upstream auth=https://login.corp `
    --upstream hr=https://hr.corp:8443
```

and the gateway prints what it built:

```text
listening on http://127.0.0.1:8819/
  SITE  OPEN                         UPSTREAM              CERT  SETTINGS
  api   http://127.0.0.1:8819/api/   https://api.corp      matt  -
  auth  http://127.0.0.1:8819/auth/  https://login.corp    matt  -
  hr    http://127.0.0.1:8819/hr/    https://hr.corp:8443  matt  -
  every site: cert matt · browser · no token · loopback only
```

- **`name=url`** mounts the site at `/name`. `/path=url` mounts it at a path instead (longest prefix
  wins), and the positional `<upstream>` is the site at `/`. A path under no site is a 404 that
  contacts nothing. Only the URL's scheme, host and port are used, and the gateway says so when a URL
  carries a path: with `api=https://api.corp/v1`, request `/api/v1/orders` to reach
  `https://api.corp/v1/orders`. A URL with `user:password@` in it is refused, a saved website's too:
  sign in with a certificate, `--windows-user` or `--request-header`.
- **`--allow "*.corp"`** reaches any matching host without listing it: `/_/https://host/path` is
  forwarded with the certificate, anything else is a 403 before a socket opens. A redirect to an
  allowed host comes back as `/_/https://host/…`, so a chain through hosts you never listed still
  works. `*` allows every host and is logged as the open relay it is.
- **`--check`** builds and validates everything — sites, certificates, files, flags — prints the same
  table, and exits without binding the port or contacting anything. Exit 0 means the configuration
  is valid; the port bind, the URL reservation for `--vhost`/`--listen` and the `--tls` binding are
  only tried at a real start.
- **`--upstream`, `--allow`, `--routes` and `--cors <origins>` repeat**, and repeats add up.

### One origin per site: `--vhost`

Under a path, an application that writes absolute paths (`/static/app.js`, `Path=/` cookies,
`<base href="/">`) or compares origins (postMessage, CSP, SameSite) trips over the prefix. `--vhost`
gives each site its own origin instead:

```powershell
certapi serve --port 8819 --cert "CN=matt" --vhost --browser `
    --upstream api=https://api.corp --upstream auth=https://login.corp --allow "*.corp"
# http://api.gw.localhost:8819/      -> https://api.corp
# http://auth.gw.localhost:8819/     -> https://login.corp
# http://hr.corp.gw.localhost:8819/  -> https://hr.corp   (allowed dynamic host; hr.corp--8443 for a port,
#                                                         http--pub.corp for plain http)
```

Browsers resolve every `*.localhost` name to loopback without a hosts-file entry; another suffix
(`--vhost gw.test`) needs one. Rewrites speak host form — a redirect from `auth` to `api` lands on
`api.gw.localhost` — and cookies keep the `Path=` the upstream wrote. The site at `/` answers on the
bare suffix (`gw.localhost`), and a site mounted at a path with no name is named after its path
(`/auth/sso` → `auth-sso.gw.localhost`). `--vhost` binds every interface, which on Windows needs a one-time URL
reservation (the `netsh` command is printed), but answers only loopback callers unless `--listen` is
also given. `127.0.0.1` keeps working in path form beside it. With `--tls` the gateway certificate also names the suffix, every site under it, and each `--allow` host on its default https port; an allowed host on another port or over http (or under `--allow *`) warns once in the browser.

### Sites with their own certificate and settings: `--routes`

When sites need different identities or different trust, describe them in a file:

```json
[
  { "name": "api", "upstream": "https://api.corp", "cert": "CN=svc-api" },
  { "name": "hr",  "upstream": "https://hr.corp:8443", "certFile": "hr.pem", "keyFile": "hr.key",
    "windowsAuth": true },
  { "name": "lab", "upstream": "https://lab.corp", "insecure": false, "caFile": "lab-root.pem",
    "revocation": "online" },
  { "name": "billing", "upstream": "https://billing.corp", "headers": { "X-Api-Key": "${env:BILLING_KEY}" } },
  { "prefix": "/", "upstream": "https://portal.corp" }
]
```

```powershell
certapi serve --port 8819 --cert "CN=matt" --insecure --routes sites.json
```

Each setting overrides the gateway's flag **for that site only**; anything a site leaves out it
inherits. Here `lab` refuses an untrusted server certificate even though the gateway runs with
`--insecure`, and trusts its own lab root; `hr` answers Windows auth while the others do not.

| Field | Meaning |
|---|---|
| `name` | The site's name: mounted at `/name`, and at `name.gw.localhost` under `--vhost`. Letters, digits and inner hyphens |
| `prefix` | Mount at this path instead of `/name`. With a `name` too, the name still labels the site in the table and is its `--vhost` host. `path` is accepted as a synonym |
| `upstream` | The site's absolute `https://` (or `http://`) URL; only scheme, host and port are used: a path in it is dropped, with a note at the start, and credentials in it are refused. `url` is accepted as a synonym |
| `cert` | A client certificate from the Windows store (subject or thumbprint), instead of the gateway's `--cert` |
| `certFile`, `certPassword`, `keyFile` | A client certificate from a file instead |
| `insecure` | `true` accepts any server certificate for this site; `false` insists on a valid one even under `--insecure`. A JSON boolean |
| `caFile` | Extra root(s) this site trusts, on top of the Windows store and the gateway's `--ca-file`. A path or a list |
| `revocation` | `none`, `offline` or `online` for this site |
| `windowsAuth` | `true` answers this site's Negotiate/NTLM challenge as you; `false` never does, even with `--windows-auth` (and cannot be combined with `windowsUser`). A JSON boolean |
| `windowsUser`, `windowsPassword` | Answer it as this account instead |
| `headers` | Headers set (replace or add) on every request to this site, after the gateway's `--request-header` rules |
| `sni` | The server name sent in this site's TLS handshake instead of its host — for a site reached by address, or one whose front end routes by a different name. Direct connections only; the certificate is then checked against this name |

Paths are relative to the file. Any value may be `${env:NAME}`, read from the environment, so a
password or key stays out of a file you share; an unset variable is an error naming the field. Two
sites on one host with different settings get separate connection pools. The startup table's
SETTINGS column and `/_certapi/routes` show what each site changes — never a secret's value.
`--routes` repeats, and its sites add to any typed with `--upstream`.

### Keep the whole gateway in a profile

A gateway you start every day belongs in the [configuration file](27-Configuration.md), so the
command is one word long:

```json
{
  "profiles": {
    "corp": {
      "cert": "CN=matt",
      "caFile": "corp-root.pem",
      "serve": {
        "port": 8819, "vhost": true, "browser": true, "token": "${env:GW_TOKEN}",
        "allow": ["*.corp"],
        "sites": [
          { "name": "api",  "upstream": "https://api.corp" },
          { "name": "auth", "upstream": "https://login.corp" },
          { "name": "hr",   "upstream": "https://hr.corp:8443", "cert": "CN=svc-hr", "windowsAuth": true }
        ]
      }
    }
  }
}
```

```powershell
certapi serve --profile corp --check     # see the table, start nothing
certapi serve --profile corp
```

`serve` takes `port`, `vhost` (`true` or a suffix), `browser`, `cors` (`true`, an origin or a list),
`corsHeaders`, `corsExpose`, `corsMethods` (each a name or a list), `corsMaxAge`, `corsCredentials`,
`token`, `allow` (a host or a list), `listen`, `cookieJar` (`true` or a file), `autoToken`,
`windowsAuth`, `windowsUser`, `windowsPassword`, `forwarded`, `maxBody`, `timeout`,
`maxConnections`, `maxRequests`, `connectionLifetime`, `retry`, `tls`, `rewriteBody` and `sites` (exactly the `--routes` format). The certificate, `insecure`, proxy, CA files, revocation,
`tlsMin` and `connectTimeout` come from the profile's top-level fields, as for every command; the
top-level `timeout`, `workspace`, `retry` and `headers` do not apply to `serve` (the gateway retries
only when `--retry` or the `serve` section's own `retry` says so, so a profile that retries `send`
does not multiply the attempts of a caller that retries too). Options with no field
(`--check`, `--quiet`, the individual browser flags, header rules, `--record`/`--replay`) are typed on
the command line alongside `--profile`.

A flag typed on the command line wins. A typed list (`--allow`, `--cors <origins>`, `--ca-file`)
replaces the profile's rather than adding to it; typed Windows credentials replace the profile's as
a pair; sites typed on the command line replace the profile's list whole, and the gateway says so. A
switch the profile turns on is turned off for one run with its `--no-` form (`--no-browser`,
`--no-tls`, `--no-vhost`, `--no-cors`, `--no-rewrite-body`, …). `certapi config show --profile corp` lists the sites with every
secret masked.

## Options

| Option | Purpose |
|---|---|
| `<upstream>` | The site at `/`: a full `https://` URL, or the name of a saved website |
| `--upstream <name>=<url>` | A site called `name`, mounted at `/name` (and `name.gw.localhost` with `--vhost`). `/path=<url>` mounts at a path instead. Repeatable |
| `--routes <file>` | Sites from a JSON file, each with its own certificate and settings ([above](#sites-with-their-own-certificate-and-settings---routes)). Repeatable |
| `--allow <hosts>` | Reach any matching host at `/_/https://host/path` (`*.corp`, exact names, `*`). Repeatable, comma-separated |
| `--vhost [<suffix>]` | One origin per site under `*.gw.localhost` (or `*.<suffix>`) instead of one path each |
| `--port <n>` | Local port to listen on |
| `--check` | Validate everything, print the table of sites, exit without starting |
| `--profile <name>` | Take the gateway from a profile's `serve` section (a global option) |
| `--cert <thumb\|subject>` | Client certificate from the Windows store |
| `--cert-issuer` / `--cert-serial` | Pick a store certificate by issuer or serial number (alone or with `--cert`) |
| `--cert-pin <pin>` | Smart-card / HSM PIN, supplied ahead of the prompt (or `CERTAPI_CERT_PIN`). Windows only |
| `--cert-file <path>` / `--cert-password` / `--key-file` | Certificate from a file instead |
| `--store <location>` | `CurrentUser` (default) or `LocalMachine` |
| `--insecure` | Ignore the upstream's server-certificate errors (a site can turn this back off). Nothing is then downloaded for the chain ([limits](#limits-and-health)) |
| `--ca-file <pem>` | Trust the root(s) in this file on top of the Windows store. Repeatable |
| `--revocation none\|offline\|online` | Check whether the upstream's certificate has been revoked by its issuer (default `none`) |
| `--revocation-strict` | Treat an undeterminable revocation status as fatal; needs `--revocation offline` or `online` |
| `--windows-auth` | Answer the upstream's Negotiate/NTLM challenge as you. Aliases `--ntlm`, `--negotiate`. Refused together with `--allow *`; a wildcard `--allow` entry prints a warning, since any host under it a caller names could ask for your sign-in. A dynamic target whose host is a configured site connects as that site |
| `--windows-user` + `--windows-password` | Answer it as this account instead |
| `--token <value>` | Require callers to send `Authorization: Bearer <value>` or `X-Certapi-Token: <value>`. An empty value is refused; under 16 characters prints a warning |
| `--listen <address>` | Also answer on this address: an IP address, `0.0.0.0`, `::`, `+`, `*` or `localhost`. A loopback address (`127.0.0.1`, `::1`, `localhost`) needs no token and stays loopback-only, even under `--vhost`. Any other address needs `--token`. With `--tls` only `127.0.0.1` or `::1` is accepted |
| `--timeout <seconds>` | How long to wait for the upstream's **response headers** (default 100). A body that streams longer is not cut off |
| `--max-body <bytes>` | Refuse a request body over the limit with 413 (`k`/`m`/`g` suffixes). Without it there is no limit, except with `--h2-listener`, which holds each request body in memory until it is whole: 64 MB there ([limits](#limits-and-health)) |
| `--max-connections <n>` | Connections the gateway may open to one site at once for requests (default 16; each WebSocket has one of its own); a request past it waits for one to come free, within `--timeout` ([limits](#limits-and-health)) |
| `--connection-lifetime <seconds>` | How long one connection to a site is used before a new one replaces it (default 600; `0` keeps a connection while it is in use). A request on it is never cut off ([limits](#limits-and-health)) |
| `--retry <n>` | Send a request to the upstream again when the connection fails or the answer is a `--retry-on` status ([retries](#retries)) |
| `--http2` | Offer HTTP/2 to https sites, so requests share one connection ([HTTP/2](#http2)) |
| `--max-requests <n>` | Requests the gateway handles at once, WebSockets included (default 256); one more is answered 503 at once. `/_certapi/` and CORS preflights do not count and are always answered ([limits](#limits-and-health)) |
| `--forwarded` | Add `X-Forwarded-For/Proto/Host` and `Via: 1.1 certapi` to forwarded requests |
| `--workspace <file>` | Resolve a saved-website `<upstream>` from a workspace file |
| `--open [<path>]` | Open the browser at the first site once listening |
| `-q, --quiet` | No startup table, per-request log or notes; warnings and the health line still print ([the log](#the-request-log)) |
| `--tls` | Serve the gateway itself over HTTPS on 127.0.0.1 with a generated gateway certificate, so `Secure` and `__Host-`/`__Secure-` cookies work. The certificate is cached in `%LocalAppData%\CertApiTester\gateway-tls` (out of the roaming profile, with the key file encrypted for your Windows account) and reused. `--tls-untrust` also removes the copy `--tls` installed in `LocalMachine\My`, from an elevated prompt. Binding the port needs an elevated prompt the first time; the exact `netsh` command is printed if it isn't available. With `--vhost` the certificate also names the suffix, every site under it and each `--allow` host on its default https port. It is regenerated within 7 days of expiry, or when it lacks a name the run needs; that run moves the `127.0.0.1:<port>` binding to the new certificate (from an elevated prompt; otherwise it prints the `netsh` commands and stops). With `--tls-trust` the new root is installed and then the old one removed; without it, a note says to add `--tls-trust` once |
| `--tls-trust` | Also install that certificate into `CurrentUser\Root` so the browser accepts it silently — explicit, logged, and reversible. Only with `--tls` |
| `--tls-untrust` | Remove the current gateway certificate, and every earlier one this tool generated, from `CurrentUser\Root`, then exit; a standalone action. It does not remove the HTTP.sys port binding |
| `--browser` | The bundle: the seven browser accommodations below at once |
| `--cors [<origins>]` | Answer CORS (Cross-Origin Resource Sharing) preflights and add the headers a script needs; with no value, for pages on this machine only (`localhost`, `*.localhost`, loopback), or for exactly the origins listed. Requests and upgrades from an origin it does not accept are refused. Repeatable |
| `--cors-max-age <seconds>` | How long a browser may cache a preflight answer (default 600). Only with `--cors` (or `--browser`) |
| `--cors-headers <list>` | The request headers every preflight is allowed, instead of whatever it asked for — so a header the front end sends that is not on the list fails in the browser, as it would against a strict server. Only with `--cors` |
| `--cors-expose <list>` | The response headers a script may read, instead of every header the upstream sent. Only with `--cors` |
| `--cors-methods <list>` | The methods every preflight is allowed, instead of the one it asked about. Only with `--cors` |
| `--cors-no-credentials` | No `Access-Control-Allow-Credentials`, so a credentialed fetch fails as against a server that does not allow credentials. Only with `--cors` |
| `--rewrite-cookies` | Strip `Domain=` and `Secure` from each `Set-Cookie` and turn `SameSite=None` into `Lax`, so the browser stores the cookie against the gateway |
| `--rewrite-location` | Bring a 3xx `Location` (and a `Refresh` header's URL) aimed at the upstream, another site or an allowed host back through the gateway, and put the site's mount in front of a path alone (`/next`) |
| `--rewrite-origin` | `Origin` and `Referer` on a forwarded request point at the upstream |
| `--strip-csp` | Drop `Content-Security-Policy` from responses |
| `--rewrite-body` | Upstream URLs written into HTML, CSS, JavaScript, JSON and XML bodies — links, script sources, a meta refresh, an API base in a config file — point back through the gateway, mapped exactly as a `Location` is. JSON's escaped `https:\/\/` form is kept escaped. JSON and XML are rewritten only when the response has a `Content-Length`; streamed JSON or XML is relayed as it arrives. Only `gzip`, `deflate` and `br` are decoded, and a body with a rewritten URL is sent decompressed. A body that is unchanged, over 32 MB, not UTF-8, corrupt, or in another or stacked encoding passes untouched. Not part of `--browser`: it buffers bodies the relay otherwise streams |
| `--referer-fallback` | A path no site owns, from a page the gateway served, is sent (307) to the same path under that page's site |
| `--allow-upgrade` | Relay WebSocket connections through your certificate |
| `--allow-framing [<origins>]` | Let pages be framed by this machine's pages or the origins listed |
| `--cookie-jar [<file>]` | Keep upstream cookies on the gateway and send them to matching hosts; with a file, kept across restarts encrypted (DPAPI) |
| `--auto-token` | Attach a bearer token captured earlier for the upstream's origin |
| `--request-header "Name: value"` | Set a header on the request before it reaches the upstream. Repeatable |
| `--remove-request-header <name>` | Strip a header from the request. Repeatable |
| `--response-header "Name: value"` | Set a header on the response before it reaches the caller. Repeatable |
| `--remove-response-header <name>` | Strip a header from the response. Repeatable |
| `--record <file.har>` / `--replay <file.har>` | Capture every exchange, or answer from a capture ([below](#record-a-session-replay-it-offline)) |
| `--h2-listener` | Answer callers over HTTP/2 as well as HTTP/1.1, with gRPC trailers, instead of through Windows' HTTP service ([reference](21-CLI-Reference.md#serving-over-https)) |

The proxy options (`--proxy`, `--no-proxy`, `--noproxy`, `--pac`, `--no-env-proxy`, `--proxy-user`),
`--proxy-header`, `--resolve`, `--connect-to`, `--interface`, `--unix-socket`, `--named-pipe`,
`--pinnedpubkey`, `--tls-min`, `--connect-timeout`, `--offline` and `-4`/`-6` apply to the gateway's
connections, WebSockets included, exactly as they do on [`send`](21-CLI-Reference.md#transport-options); without
`--connect-timeout` the name lookup and each address still get at most 15 seconds here ([limits](#limits-and-health)).
The gateway hands back each redirect and the exact bytes the site sent, so `-L`/`--location`,
`--max-redirs`, `--show-redirects`, `--compressed` and `--http3` are refused with a usage error.
`--http2` ([HTTP/2](#http2)) and the retry options ([retries](#retries)) apply. `--sni` names the server
in every site's handshake (a site's own `"sni"` wins), direct connections only. The gateway answers
`/_certapi/health` (state as JSON) and `/_certapi/routes` (sites, settings, allow list) itself, on
`127.0.0.1` and on every virtual host alike, with `--h2-listener` too; both honour `--token`, and
nothing under `/_certapi/` is ever forwarded.

## The request log

`serve` writes a line per request to stderr. A thread of its own writes the log, so a request
never waits for the console:

- **To a console window**, at most 20 request lines a second are shown. The rest of that second
  is counted on one line: `… and 140 more requests in that second`. A page load through ten sites
  is hundreds of requests, and on a remote desktop (a VDI, RDP, Citrix) drawing that much
  scrolling text costs the session more than relaying the requests. Warnings, 5xx answers and
  failed requests have a limit of their own, 100 a second, so ordinary traffic does not crowd
  them out. With `--log-file`, the file still gets every line.
- **QuickEdit is turned off while the gateway runs** (even with stdin redirected), and back on when
  it stops. With QuickEdit
  on, a click in a classic console window starts a selection, and every write to the window waits
  until the selection ends. Before 1.96.0 that stopped the gateway and every page relayed through
  it. Windows Terminal never paused output that way.
- **Credentials in an address** (`?token=…`, `?api_key=…`) are shown as `REDACTED`.
- **If the console still cannot keep up**, lines that do not fit in the log's queue (10,000) are
  counted and reported (`… 312 log lines not written: the console could not keep up`), not waited
  for. With `--log-file`, they still reach the file.
- **To a file or a pipe**, every line is written: `certapi serve … 2> gateway.log`. `-q` turns the
  startup table, the request lines and the gateway's notes off; warnings and the health line still print. `--trace` is different: it writes each network event as it happens, on the request's
  own thread, so on a remote desktop send it to a file (`--trace-file`).

## Retries

```powershell
certapi serve https://api.corp --cert "CN=svc-orders" --port 8443 --retry 2
```

With `--retry <n>` the gateway sends a request to the upstream again, on its caller's behalf, when
the connection fails (refused, reset, no answer in time) or the upstream answers one of the
`--retry-on` statuses (default `429,502,503,504`). The wait between attempts is the one `send` uses:
`--retry-delay` (default 500 ms) doubled each time with a little jitter, or what a `Retry-After`
header asks for. `--retry-on`, `--retry-delay`, `--retry-unsafe` and `--no-retry-transport` shape
these retries, so without `--retry` (or `retry` in the profile's `serve` section) each is a usage
error.

- **The caller never waits longer than without it.** Every attempt, and every wait between them,
  shares `--timeout`. A wait that would outlast it is not started: the answer in hand is relayed
  instead, so a `503` with `Retry-After: 120` reaches the caller at once.
- **Only requests that are safe to send twice**: `GET`, `HEAD`, `OPTIONS`, `PUT` and `DELETE`, unless
  `--retry-unsafe` adds `POST` and `PATCH`. `--no-retry-transport` keeps to the statuses.
- **A body is sent again whole when the gateway holds it.** One up to 1 MB with a declared length is
  read before it is forwarded, and goes again from its start. A larger or chunked one streams
  through as it arrives, so it is sent again only when the connection failed before any of it was.
- **A site the gateway has paused** ([limits](#limits-and-health)) is not tried again at once: the pause
  is the answer until it ends.
- **When the attempts run out**, the last answer (or the last error, `502`/`504`) is the one relayed.
  The request line says how many it took: `GET /orders  -> 200  412 ms  (3 attempts)`.

A caller that already retries can leave the gateway's off; one that cannot (a page, a script, a
tool you do not control) gets the retries here.

## HTTP/2

`--http2` offers HTTP/2 to every https site. A site that speaks it then carries many requests at
once on one connection, with one certificate handshake, instead of one connection and handshake
each (up to `--max-connections`); a busy caller that sends requests in parallel waits less and opens
fewer connections through the machine's security software. When one connection is full (the site's
own limit on requests at once) another is opened. A site without HTTP/2 answers in HTTP/1.1 as
before: the version is agreed in the TLS handshake. Plain `http://` sites stay on HTTP/1.1 unless
`--http2-prior-knowledge` says that they speak HTTP/2 from the first byte. Sites with Windows sign-in
(Negotiate/NTLM belongs to an HTTP/1.1 connection) and relayed WebSockets always use HTTP/1.1. The request line ends `HTTP/2` for a request that used it. Without `--http2` the
gateway speaks HTTP/1.1, which is what `--http1.1` asks for; `--http3` is refused.

## Certificates while the gateway runs

A gateway that runs for weeks outlives its client certificate. So, while it runs:

- **It looks for a renewal every 5 minutes**, choosing each certificate the way the start did: the
  store query again (`--cert`, `--cert-issuer`, a site's `"cert"`), or the file again when it has
  changed (`--cert-file`, a site's `"certFile"`). A certificate that is valid now and lasts longer
  than the one presented is a renewal. It is presented from the next connection on, without a
  restart; a request already under way finishes on the old one. The log says so, under `-q` too:
  `certificate renewed: 'CN=svc-orders' 3F2A…, valid until 2027-11-20, is presented from now on in place of 91C0… (valid until 2026-11-28)`.
- **A renewal in the store does not stop the next start either.** After a renewal both the old and
  the new certificate are in the store with the same subject. When every match is one subject from
  one issuer, every command now takes the newest (valid now, made for client authentication,
  latest expiry) and says which; matches from different issuers still need `--cert-issuer` or
  `--cert-serial`, as before.
- **A certificate named by thumbprint is never renewed this way**: a renewal has another thumbprint.
  Name it by subject (with `--cert-issuer` if need be) to have renewals taken.
- **Expiry is said ahead of time.** Within 14 days of a certificate's expiry, a warning is written
  once a day; once it has expired, once an hour, since every site that checks it now refuses the
  connection. `/_certapi/health` lists each certificate presented, with its `notAfter` and
  `daysLeft`, for a monitor to raise the renewal before the outage:

```json
"certificates": [ { "subject": "CN=svc-orders", "thumbprint": "3F2A…", "notAfter": "2027-11-20T09:00:00Z", "daysLeft": 369 } ]
```

## Limits and health

On a managed work machine every connection the gateway opens goes through software that sits
under the network stack: antivirus and endpoint protection, data-loss and web filters, the VDI's
own drivers. So the gateway keeps what it asks of the machine bounded:

- **At most 16 connections per site at once** (`--max-connections`). A request past that waits
  for a connection to come free, and the wait counts toward `--timeout`. Many requests at once (a
  busy page over HTTP/2 with `--tls`, several tabs, a script) then cost at most 16 TLS handshakes
  per site. Each relayed WebSocket has a connection of its own, outside the 16.
- **Each connection is replaced after 10 minutes** (`--connection-lifetime`), once the request on it
  is done; a request in flight is never cut off. A site in steady use otherwise keeps its
  connections for as long as the gateway runs, and a site that moves (a DNS failover, a load
  balancer whose members changed) is not followed until a restart. Connections that go idle close
  after a minute, as before, so this adds a handshake every 10 minutes only to a site in constant use.
- **At most 256 requests at once** (`--max-requests`). One more is answered `503` straight away,
  with `Retry-After: 1`. A relayed WebSocket counts as one for as long as it is open. The
  gateway's own `/_certapi/` endpoints and CORS preflights reach no upstream, so they do not count
  and are always answered: `/_certapi/health` still answers when the gateway is full.
- **With `--h2-listener`, a request body is at most 64 MB** unless `--max-body` says otherwise. That
  listener holds each body in memory until it is whole; a larger one is answered `413`. The default
  listener streams bodies, and has no limit without `--max-body`. An HTTP/1.1 request with a chunked body
  (`Transfer-Encoding: chunked`) is answered `501` there: send it with `Content-Length` or over HTTP/2.
- **A caller has to keep its sending side open until the answer has arrived.** One that closes it
  after its request, as `nc -N` does, looks the same as one that has left, and its request is given
  up after about two seconds.
- **An address that keeps failing is left alone for a while.** After 5 failed connection attempts
  to a host and port within 30 seconds, the gateway stops dialling it for 10 seconds, and its
  requests get `502` with the reason (`certapi paused new connections for 10 s after 5 failed
  attempts in a row (app.corp:443)`). Then one attempt goes through as a trial while the others
  still wait (another, if it takes longer than the connect limit below: 15 seconds, or
  `--connect-timeout`): if it fails, the pause starts again, twice as long, up to a minute; if it
  succeeds, or any connection to that address does, the pause is over. Attempts that fail
  together, a whole page at once, pause the address once. Without this, an unreachable site made
  the gateway dial again for every request the browser retried, and a burst of failing
  connections is what endpoint protection reads as a scan.
- **Through a proxy**, the gateway connects to the proxy, so the proxy's address is the one paused
  when it cannot be reached, and every site behind it waits. A site the proxy refuses (it answers
  the CONNECT with an error, or a sign-in to the proxy fails) gets the proxy's answer in a `502`
  each time, and each refusal counts as a failed connection in the health line. The gateway does
  not refuse such a site in the proxy's place: with a failover list (`PROXY a; PROXY b`), .NET
  would take that for proxy `a` failing and avoid it for half an hour.
- **A connect waits at most 15 seconds at each step**: the name lookup, then each address the
  name has, in turn. When none answers, the request gets `504` naming the address. A connect held by
  security software, or sent down a route that drops it, gives up then, instead of after Windows'
  own timeout (about 21 seconds an address) or, held, never; and a name whose first address goes
  nowhere (an IPv6 route that drops everything) still reaches the next one. `--connect-timeout`
  sets another limit, and then also bounds the whole connection setup: TCP, a proxy tunnel and the
  TLS handshake. Without it the handshake has no limit of its own, so a smart card's PIN prompt is
  not cut short.
- **With a PAC script or WPAD, the system proxy is asked once per site.** Otherwise .NET asks before
  every request, and with automatic configuration each lookup is a blocking call into the WinHTTP
  auto-proxy service that every program on the machine shares. A proxy answer is reused for five
  minutes, and a "no proxy" answer for 30 seconds, because a lookup that fails also answers "no
  proxy". A site whose answer is a failover list (`PROXY a; PROXY b`), or that has no answer when
  its first request comes, keeps .NET's own lookup, so failover keeps working. A manual proxy, or
  none, is left as it is: .NET answers those without WinHTTP.
- **With `--insecure`, nothing is downloaded for the server's certificate chain.** Windows otherwise
  looks for a missing intermediate (its AIA address), runs Automatic Root Update for a root it does
  not know (a fetch from windowsupdate.com), and under `--revocation` fetches revocation lists.
  `--insecure` accepts the certificate whatever they say, and on a network without the internet
  each of those waits about 15 seconds per connection. On such a network, `--offline` keeps the
  AIA and revocation fetches away from a gateway that checks certificates.

Once a minute, while there is traffic, the gateway writes a **health line**, under `-q` too:

```text
health 14:03:12: 312 requests in the last minute (4 now) · connections 9 open, 3 new, 0 failed · 41 threads · 512 handles · 96 MB · machine 1,204 TCP (310 closing)
```

The last figure is the whole machine's: Windows has about 16,000 ports for outgoing
connections, and when they run out every program's new connections fail. The gateway warns when
the machine passes 10,000, and when its own connection failures, open connections, threads,
handles or memory pass what relaying a browser's pages needs. `/_certapi/health` carries the same
figures as JSON, under `load`. If a session ever freezes, these lines are the record of what the
gateway held in the minutes before. Keep them in a file that survives a restart:
`certapi serve … 2> "$env:LOCALAPPDATA\certapi-gateway.log"`, or a folder IT says is kept on a
remote desktop. On a network drive such as `H:`, the last lines may never arrive when the network
is what stops.

## Revocation checking

`--revocation none|offline|online` (default `none`) and `--revocation-strict` apply to the gateway's
own connection to the upstream, exactly as they do on [`certapi send`](21-CLI-Reference.md#send): a
certificate the upstream's issuer has revoked is refused even past a pinned thumbprint, an
indeterminate status is not fatal unless `--revocation-strict` asks for that, and `--insecure` still
overrides both. The gateway **enforces** the setting on every forwarded call — it just has no per-call
diagnostics object of its own to report a status back through, the way `send`'s `--json` envelope does.
See [Certificates & mTLS](06-Certificates-and-mTLS.md#checking-for-revocation) for what the modes mean.

## Header rules

`--request-header`, `--remove-request-header`, `--response-header`, and `--remove-response-header`
apply to forwarded HTTP traffic, with or without `--browser` — a header rule is not a browser
concern. Setting a header replaces it if one was already present and adds it otherwise; naming the
same header to both a set flag and a remove flag on the same side removes it, since removal wins over
setting. On the response side these rules apply *after* `--browser`'s own rewrites (CORS, cookies,
`Location`), so a header you set here wins over one the gateway injected.

`Connection`, `Proxy-Connection`, `Keep-Alive`, `Transfer-Encoding`, `Content-Length`, `TE`, `Trailer`, `Upgrade`,
`Proxy-Authenticate`, `Proxy-Authorization`, and `Host` are refused with a usage error naming the
header and why, rather than silently ignored — the first ten frame the HTTP message and the HTTP
stack manages them, and `Host` is set by the gateway's own HTTP client from the upstream URI, so a
rule for it would only ever half-apply. A header name that is missing, or that carries a character
an HTTP field name cannot hold — a space, an embedded colon — is a usage error too, for the same
reason: the header could never match, so the rule would be dropped rather than applied. The request
rules act on a relayed WebSocket upgrade too. None of the rules touches a CORS or PNA (Private
Network Access) preflight the gateway answers itself, or its own error pages.

## Browser accommodations

A plain relay hands a browser exactly the headers that make it refuse the response — a tab checks
things curl and a script never do, like origin policy, cookie attributes, and where a redirect
actually leads. Without the flags below the gateway stays a faithful relay — apart from a few
headers that would leave state on its own origin, which are always dropped (below) — and that is
exactly what protects every existing non-browser caller. `--browser` is the bundle that turns
on seven accommodations at once — `--cors`, `--rewrite-cookies`, `--rewrite-location`,
`--allow-upgrade`, `--rewrite-origin`, `--strip-csp` and `--referer-fallback` — and each one is also
usable on its own. `--cookie-jar` and `--auto-token` stay opt-in, because they make the gateway hold
session state on your behalf.

`--cors [<origins>]` answers a preflight at the gateway and adds the response headers a script needs
in order to read the reply. With no value it answers pages served from this machine — an origin on
`localhost`, a `*.localhost` name or a loopback address — and never a public site; give it a
comma-separated list to allow exactly those origins instead. The gateway's own origin is always
allowed.

An upstream that answers CORS for itself has its `Access-Control-*` headers replaced by the
gateway's — two `Access-Control-Allow-Origin` values would be refused — and the log says so once per
site, naming the origin the upstream had allowed, so a policy that only seems to work through the
gateway is not a surprise later.

A preflight protects only the requests that need one: a form `POST`, an image or a WebSocket from
another site arrives without asking. So the gateway also refuses, with 403 and before anything is
forwarded, any request or upgrade whose `Origin` it would not answer CORS for (with `--cors` off,
anything but this machine's pages), and any request marked `Sec-Fetch-Site: cross-site` that is not
a top-level page load. Programs such as `curl`, which send neither header, are not affected. The
HTTP/2 listener (`--h2-listener`) runs the same checks on HTTP/2 and HTTP/1.1 requests, and ends a
connection that sends more than 64 `CONTINUATION` frames in one header block. See
[Browsers and Private Network Access](#browsers-and-private-network-access), below, for the further
check Chrome runs on top of CORS.

`--rewrite-cookies` is what lets the browser actually keep the cookie: a `Set-Cookie` loses its
`Domain=` attribute and its `Secure` attribute, and `SameSite=None` becomes `SameSite=Lax`, so the
cookie can be stored against the gateway rather than the upstream the browser never directly talked
to.

`--rewrite-location` keeps a redirect on the gateway: a 3xx `Location` aimed at the upstream comes
back pointing at the gateway instead, and one aimed at another site or an `--allow`ed host comes back
through that site (or `/_/https://host/…`), so a login → app → login chain stays on the certificate.
A path alone (`Location: /next`) gets the site's mount in front of it (`/api/next`), because the browser
would otherwise look for it at the gateway's root; `next` and `../up` need no help.
One aimed anywhere else is left exactly as the upstream wrote it, and logged — because that hop
leaves the gateway, and your client certificate leaves with it.

`--rewrite-origin` points `Origin` and `Referer` at the upstream, for the login form whose CSRF check
compares them with its own host. `--strip-csp` drops `Content-Security-Policy`, which names hosts the
page can no longer reach through the gateway. `--referer-fallback` sends a path no site owns, asked
for by a page the gateway served, to the same path under that page's site — for the application that
writes absolute paths (`--vhost` removes the need entirely).

**Logins that cross hosts.** A browser stores every cookie against the gateway's one origin, so a
`Domain=.corp` session cookie set by `login.corp` never reaches `app.corp` on its own. `--cookie-jar`
keeps upstream cookies on the gateway against the real upstream URL and sends them to every matching
host; with a file (`--cookie-jar session.bin`) the jar survives a restart, encrypted for your Windows
user and never written in the clear. `--auto-token` attaches a bearer token captured earlier for the
upstream's origin. `--windows-auth` answers an upstream's Negotiate/NTLM challenge as you (or as
`--windows-user`), so a browser or script with no Windows identity gets through an IWA site.

`--allow-upgrade` relays WebSocket connections to the upstream through your certificate, the same way
every other forwarded request is. The browser is told the sub-protocol the upstream chose. When the
upstream refuses, or does not answer within `--timeout` (30 seconds unless it is given), the
browser's connection is closed with code 1011 and the log says why. Windows does not let the gateway pass
on the close codes 1012 to 1014: 1012 (service restart) reaches the browser as 1001, and 1013 and 1014 as
1011, with the site's own code and reason in the text.

`--allow-framing` lets a page be shown inside a frame — a developer portal, a dashboard shell,
Storybook. The upstream's `X-Frame-Options` and any CSP `frame-ancestors` are replaced with
`frame-ancestors 'self'` plus pages on this machine, or exactly the origins you list
(`--allow-framing http://localhost:3000,https://*.dev.localhost:*`). It is not in `--browser`,
because it lowers the page's clickjacking guard. `--open` opens your browser at the first site once
the gateway is listening (or at the path you give).

**Always dropped.** Some headers would leave lasting state on the gateway's own origin, which every
site and every later session shares, so they are removed whatever the flags:
`Strict-Transport-Security` (HSTS ignores ports — it would pin `localhost` to https for every other
local tool), `Alt-Svc`, `NEL`, `Report-To`, `Reporting-Endpoints`, `Public-Key-Pins` and `Expect-CT`.
While all sites share one origin (no `--vhost`), so are `Service-Worker-Allowed` and
`Clear-Site-Data`: one site must not claim a service worker over, or wipe the cookies of, the others.
Over plaintext, a policy's `upgrade-insecure-requests` and `block-all-mixed-content` are removed
(they would send the page to an https port nothing answers) and a cookie's `Partitioned` attribute
is dropped, since it requires `Secure`. With `--rewrite-location`, `Link` and `Content-Location`
URLs are rewritten as a `Location` is.

Over the default plaintext loopback origin, a cookie named `__Host-…` or `__Secure-…` cannot work at
all: it requires the `Secure` attribute, which no browser accepts over plaintext `http://127.0.0.1`.
Rather than dropping such a cookie behind your back, the gateway still relays it and names it in a
warning. `--tls` is the fix, because it serves the gateway itself over HTTPS.

## Record a session, replay it offline

Two ends of one HTTP Archive (HAR) format: capture what the real upstream says while it is up,
then answer from that capture when it is gone — a plane, a demo, an upstream that has been
decommissioned, or a test suite that must not hit production.

```powershell
# capture: every forwarded exchange of this session, written on Ctrl+C or when the window is closed
# (replacing session.har)
certapi serve https://api.internal --port 8443 --cert "CN=My Client" --record session.har

# replay: the upstream is never contacted; answers come from the file
certapi serve https://api.internal --port 8443 --replay session.har
```

`--record` redacts credential headers by default — `Authorization`, `Proxy-Authorization`,
`Cookie`, `Set-Cookie`, `X-Api-Key`, `X-Auth-Token`, and any header named like a token, secret,
password, key, session or credential (CORS `Access-Control-*` headers and `WWW-Authenticate`
are never redacted) — since a recording is a file people share. Credential query values are
redacted in the request address and in a redirect's `Location`, and credential fields (a password,
`access_token`, `refresh_token`, a secret) in JSON and form bodies, sent and received, become
`REDACTED`. The rest of each body is kept as it was. A body in an encoding that certapi does not read,
such as `zstd`, is left out with a comment. `--record-include-secrets` keeps everything. `--replay` matches a request the way `mock --har`
does — method and path, query included when it disambiguates, in recorded order for a repeated
call — and answers a path the session never saw with 404. The browser options and the response
header rules act on a recorded answer as on a live one. The two flags are mutually exclusive:
you cannot record a session you are inventing. Because the format is the same one `mock --har`
reads, a session recorded here can also be replayed by `certapi mock --har session.har` without a
gateway at all. A recording made elsewhere works too: browsers save a compressed body decoded, and
`--replay` then answers it decoded, without the recorded `Content-Encoding`.

The file is written when the gateway stops, so the start makes sure that it can be: a missing folder
is made, and a target that cannot be written is refused with exit code 3, by `--check` too (which makes
nothing). If the file still cannot be written at the end, the recording is kept in the temporary
folder, a warning names the file, and the exit code is 1.

The session is held in memory until the gateway stops, so the bodies it keeps are bounded: at most
32 MB per body, and about 128 MB of memory for all of them together, counting the requests still
in flight. (A kept body is held as text, two bytes a character, so that is roughly 64 MB of
bodies.) Bodies are copied as they stream through, so recording does not hold up the relay. An
exchange past either limit is still recorded (method, URL, headers, status) with an empty body and
a `comment` saying why, with the body's size where it is known. When the gateway stops it says how
many bodies were left out. Replaying such an exchange answers with an empty body and drops its
`Content-Encoding`.

## Browsers and Private Network Access

Browsers increasingly stop a page on a public site from reaching a loopback or private address.
Chrome first did this with a preflight (Private Network Access: `Access-Control-Request-Private-Network:
true`, answered with `Access-Control-Allow-Private-Network: true`) and, from Chrome 142, asks the user
for permission instead ([Local Network Access](https://developer.chrome.com/blog/local-network-access)).
The gateway does not rely on either. It answers the PNA question only for an origin it already
accepts, it accepts no public origin unless you list it with `--cors <origins>`, and it refuses
cross-site requests and upgrades from origins it does not accept (above).

Two more protections hold whatever the browser does. A loopback-only gateway answers only requests
whose `Host` is a loopback address, `localhost` or a `*.localhost` name, and answers anything else
with 421 — this is what stops DNS rebinding, where an attacker's page makes its own name resolve to
`127.0.0.1` and so becomes same-origin with the gateway. The same check keeps a web page from reading the gateway's
own `/_certapi/routes` and `/_certapi/health`, or the detail in a 502 or 504 answer.

**On a shared machine** — a remote-desktop or terminal server, a jump host — every account signed in
to it can reach `127.0.0.1:<port>`, and so can use your client certificate through the gateway. Use
`--token` there.

## Add a shared secret, share the gateway

Because anything on your machine could hit the loopback port, you can require a token so only your own
tools get through:

```powershell
certapi serve https://internal-api.example.com --port 8443 --cert "CN=My Client" --token s3cret
# callers send:  Authorization: Bearer s3cret   (or X-Certapi-Token: s3cret)
```

`Bearer` may be written in any case. The token header is stripped before the request is forwarded and never recorded. A CORS preflight is
answered without it, because a browser cannot attach a header to one.

`--listen 0.0.0.0 --token s3cret` (or a LAN address) lets a VM, a container or a teammate use the
gateway. The token is required, because anything that reaches the port then reaches your client
certificate. On Windows a non-loopback address needs a one-time URL reservation; the exact
`netsh http add urlacl` command is printed when it is missing.

## Gateway vs. mock

- **`serve`** forwards to a **real** upstream, adding your certificate — for reaching a cert-protected
  service from a tool that can't do mTLS.
- **`mock`** *is* the endpoint — a fake server that echoes requests, for testing without a real API
  (application programming interface).
  See [Mock Server](18-Mock-Server.md).

Next: [MCP Server](20-MCP-Server.md).
