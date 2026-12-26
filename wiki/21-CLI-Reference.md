# 21. CLI Reference (`certapi`)

Every command, every option, every default.

All of it is in one file, `certapi.exe`. The [terminal interface](#tui) uses the same workspace and
certificates as every other command. See [Installation](02-Installation.md) for the
download.

> **The tool's own help is authoritative.** `certapi <command> --help` (or `certapi help <command>`) prints the same options
> straight from the binary you are running. This page explains what they are *for*, what they
> default to, and how they interact — the parts a terse help screen cannot carry.

## How to read this page

- **`<angle brackets>`** are values you supply; **`[square brackets]`** are optional.
- **Repeatable** options may be given more than once and accumulate.
- Every option lists its **default** when it has one. "Off" means the behaviour is absent unless
  you ask for it.
- Options in [Shared option blocks](#shared-option-blocks) are documented once. Each command's
  section names which blocks it accepts, rather than repeating sixty lines twenty times.
- A **configuration profile** can supply a default for most options, so they need not be typed at
  all — see [Configuration](27-Configuration.md). The rule everywhere is the same: **an explicitly
  typed flag beats the profile, and the profile beats the built-in default.**

## Commands

| Command | Purpose |
|---|---|
| [`send <url>`](#send) | Send a one-off request |
| [`batch [file\|-]`](#batch) | Stream many URLs or NDJSON requests over one warm mTLS pool |
| [`curl <args…>`](#curl) | Run a pasted curl command with curl's meaning, through `send` |
| [`call <spec> <operation>`](#call) | Call an OpenAPI operation by its operationId, checked against the spec |
| [`token`](#token) | Fetch an OAuth 2.0 access token (and optionally save it) |
| [`run <path>`](#run) | Run saved requests as a pass/fail suite, or a chain |
| [`fuzz <base-url>`](#fuzz) | Discover endpoints from a wordlist |
| [`bench <url>`](#bench) | Measure an endpoint's latency under load |
| [`sse <url>`](#sse) | Stream Server-Sent Events |
| [`ws <url>`](#ws) | Open a WebSocket, send messages, print what arrives |
| [`signalr <hub-url>`](#signalr) | Connect to a SignalR hub: invoke methods, print the events it sends |
| [`mqtt <broker-url>`](#mqtt) | Subscribe and publish over MQTT (`mqtts://`, `wss://`) |
| [`browse <url>`](#browse) | Render a page in WebView2 with the certificate: screenshot, PDF, DOM |
| [`crawl <url>`](#crawl) | Crawl a site with the certificate: broken links, or an offline mirror |
| [`tls <host[:port]>`](#tls) | Inspect any TLS service: chain, protocol, the CAs it asks a certificate from |
| [`cors <url> --origin <o>`](#cors) | Would a browser on that origin allow this request? Preflight and all |
| [`certs`](#certs) | List client certificates, inspect one, or run fleet health radar |
| [`inspect [<value\|file\|->]`](#inspect) | Decode JWT, SAML 2.0, ASN.1/X.509/CRL/OCSP, SPNEGO/NTLM, and OIDC offline |
| [`selftest`](#selftest) | Prove the mutual-TLS path end-to-end against a loopback server |
| [`mock`](#mock) | Run a local test server to fire requests at |
| [`import`](#import) | Import cURL, OpenAPI, HAR, Postman, Insomnia, or WSDL |
| [`export`](#export) | Export as OpenAPI, a workspace, or markdown notes |
| [`workspace`](#workspace) | Manage Git-native plain-text folder workspaces (`.http`, `.env`, `.env.local`) |
| [`cassette`](#cassette) | Record, inspect, replay, diff, and export `.certsnap` session cassettes |
| [`diff-env`](#diff-env) | Cross-environment contract drift and regression radar (staging vs production) |
| [`graphql`](#graphql) | First-class GraphQL client: introspect (SDL), query, and WS/SSE subscribe |
| [`trust`](#trust) | Pin server-certificate thumbprints per host |
| [`serve <upstream>`](#serve) | Run a local mutual-TLS gateway that forwards to an upstream |
| [`daemon`](#daemon) | Manage the background warm mTLS connection and certificate daemon |
| [`pki`](#pki) | Run a local enterprise PKI lab (Root/Intermediate CA, CRL, OCSP, ACME/EST) |
| [`audit <url>`](#audit) | Audit an API for TLS/mTLS, headers, CORS, JWT, and BOLA/IDOR (SARIF 2.1.0) |
| [`tui [<url>]`](#tui) | Full-screen interactive terminal workbench (Cyclorama Dawn ANSI) |
| [`guard <url>`](#guard) | Continuously monitor mTLS/API health, latency SLOs, and cert expiry (Prometheus `/metrics`) |
| [`twin`](#twin) | Run a stateful offline digital twin from OpenAPI and/or HAR recordings |
| [`mitm`](#mitm) | Run a transparent HTTP/HTTPS CONNECT mTLS interceptor with dynamic leaf certs and HAR/OpenAPI export |
| [`map <url>`](#map) | Crawl and reverse-engineer an authenticated portal into OpenAPI 3.1, collections, and Markdown docs |
| [`trace`](#trace) | Stream Windows ETW kernel Schannel and .NET TLS handshake events with zero proxy |
| [`mcp`](#mcp) | Run a Model Context Protocol server for AI agents |
| [`doctor <url>`](#doctor) | Diagnose a connection stage by stage |
| [`proxy [<url>]`](#proxy) | Show proxy settings, and which proxy a URL gets |
| [`connections <url>`](#connections) | Are connections actually being reused? |
| [`config`](#config) | Show the configuration file and profile in effect |
| [`completion`](#completion) | Tab completion for PowerShell, Bash, and Zsh |
| [`update`](#update) | Replace this certapi with the latest release |
| `help [command]` | Show help for a command |

## Global options

These work on **every** command, before or after its own options.

| Option | Default | What it does |
|---|---|---|
| `--debug` | off | Verbose diagnostics on stderr: what was resolved, which certificate was chosen, which proxy, what was negotiated. The first thing to reach for when a command does something you did not expect. Each line carries the time since the process started — `debug: [+0.059s] GET https://…` — so a slow step shows as a gap: the first line's offset is the program's own start, and the workspace and certificate-store lines say how long reading each took. Credential headers (`Authorization`, `Cookie`, API keys, ...) are masked, here and in `--log-file` |
| `--log-file <path>` | none | Also append every diagnostic and all stderr output to this file; the screen still shows them. Each line has the clock time and the same `[+seconds]` offset. Commands running at the same time can share one file |
| `--config <file>` | discovered | Use this configuration file instead of the discovered one — see [Configuration](27-Configuration.md) |
| `--profile <name>` | file's default | Use this named profile from the configuration file |
| `--no-config` | off | Ignore configuration files entirely. Every command then behaves exactly as it did before profiles existed, which is what makes it the right first step when a command behaves oddly. Not with `--config` or `--profile` |
| `--trace` | off | Report what the network stack itself did — DNS, TCP, TLS handshake, connection reuse, request lifecycle. Redacted by default; see [Watching the network stack](#watching-the-network-stack) |
| `--trace-verbose` / `--trace-file <path>` / `--trace-filter <s>` | off | More detail, a file instead of stderr, or only lines containing these substrings (repeatable). Each one turns `--trace` on by itself |
| `--trace-include-secrets` | off | Keep credential values in the trace instead of redacting them. Needs `--trace`, or an option that turns it on |
| `--safe-mode` | off | Enforce corporate read-only mode (also settable via top-level or per-profile `"safeMode": true` in `certapi.config.json`): blocks non-idempotent HTTP methods (permitting `GET`, `HEAD`, `OPTIONS`, and read-only GraphQL `query` operations), outbound WebSocket/MQTT/SignalR writes, active audit probes, and host trust/proxy mutations (exit `2`) |

Global options take the `--name=value` form too (`--profile=corp`), a single-value one given twice is
a usage error, and nothing after `--` is read as one. `certapi --version` (or `-v`) prints the
version.


## Repeating an option

An option whose value is a list may be given more than once, and the occurrences add up:
`--noproxy a.corp --noproxy .lab` is `--noproxy a.corp,.lab`. That holds for `-H`, `-F`, `--var`,
`--param`, `--assert`, `--capture`, `--ca-file`, `--resolve`, `--noproxy`, `--retry-on`,
`--trace-filter`, `--diff-ignore`, `--diff-ignore-header`; `--query` on `send`; `--for` on `token`; `-m`/`--message` on `ws`; `--allow` on `mcp`; and on `serve` for `--upstream`,
`--routes`, `--allow`, `--cors <origins>` and the four header-rule options.

Every other option takes one value, and giving it twice is a usage error rather than a guess at
which one you meant: `--cert a --cert b` is refused, not resolved to `b`. The global options follow
the same rule.

## Turning a profile's switch off

A switch a [configuration profile](27-Configuration.md) turns on is turned off for one run with its
`--no-` form: `--no-insecure` and `--no-revocation-strict` on every command that has the switch, and
on `serve` `--no-browser`, `--no-vhost`, `--no-tls`, `--no-rewrite-body`, `--no-forwarded`, `--no-auto-token`,
`--no-windows-auth`, `--no-cors` and `--no-cookie-jar`. Typing a switch and its `--no-` form together
is a usage error.

## Help, typos and curl habits

`certapi <command> --help` (or `-h`) prints that command's options; `certapi help <command>` is the
same. Help is printed before any configuration is read, so it works while a configuration file is
broken.

A mistyped option names the closest one the command has: `--insecur` gets
"Did you mean '--insecure'?". Single-letter options are case-sensitive (`-H` is a header, `-h` is
help); long ones are not.

curl options with the same meaning are accepted wherever the option they stand for is:

| curl | certapi |
|---|---|
| `-k` | `--insecure` |
| `-i` | `--include` |
| `-I` / `--head` | `--head` on `send`: HEAD, headers printed |
| `-s` / `--silent` | `-q, --quiet` |
| `-S` / `--show-error`, `-#` / `--progress-bar` | accepted on `send`, and change nothing |
| `-u` / `--user` | `--basic` |
| `-x` | `--proxy` |
| `-U` | `--proxy-user` |
| `-A` / `--user-agent` | `--user-agent` on `send` |
| `-e` / `--referer` | `--referer` on `send` |
| `-f` / `--fail-with-body` | `--fail` |
| `--max-time`, `-m` | `--timeout` |
| `--oauth2-bearer` | `--bearer` |
| `--cacert` | `--ca-file` |
| `--key` | `--key-file` |
| `-E` / `--cert <file[:password]>` | `-E` among the [certificate options](#certificate-options); on `certapi curl`, `--cert` too |
| `-L` / `--location`, `--compressed` | accepted wherever requests are sent; both are already the default |
| `--tlsv1.2`, `--tlsv1.3` | `--tls-min` |
| `-d @file` | on `send` and `bench`, reads the body from the file — byte for byte when it is not text |
| `--data-binary`, `--data-raw` | on `send`: `--data-binary` is `--data`, `--data-raw` a literal body |
| `-T` / `--upload-file` | `--upload-file` on `send`: `PUT` of the file |
| `-G` / `--get` | `--get` on `send`: the data goes in the query |
| `-O` / `--remote-name` | `--remote-name` on `send` |
| `--url <url>` | the URL on `send` |
| `-b` / `--cookie` | `--cookie` on `send`: a `name=value; …` string, or a Netscape cookie file (what `curl -c` writes) |
| `--data-urlencode` | `--data-urlencode` on `send`, all five of curl's forms |
| `-w` / `--write-out` | `--write-out` on `send`, with curl's variable names |
| `-C` / `--continue-at` | `--continue-at` on `send` (with `-o`) |
| `-r` / `--range` | `--range` on `send` |
| `--max-filesize` | `--max-filesize` on `send` |
| `--connect-to`, `--interface`, `--unix-socket`, `--pinnedpubkey`, `--proxy-header`, `--http2-prior-knowledge` | the same, among the [transport options](#transport-options) |

Single-letter options bundle as in curl: `-sSL` is `-s -S -L`, `-sk` is `-s -k`, and a letter that
takes a value takes the rest of the word, so `-XPOST`, `-HAccept:text/plain` and `-sSXPUT` work.
A word that follows an option needing a value is that value, even when it starts with `-`
(`-H -kv`, `-d -1`).

Two curl options keep a different meaning and are refused on `send` with what to use instead:
`-c` (`--cookie-jar`, which both reads and saves) and `-v`/`--verbose` (`--include`, `--debug`,
`--trace`). curl's `--json <data>` is refused too, because certapi's `--json` prints a result
envelope and takes no value. A command that does not send requests says so for the request options
above.

To run a curl command exactly as curl would read it — redirects followed only with `-L`, `-d` a form
body, `-c` and `-v` as curl has them, `--json <data>` — paste it into [`certapi curl`](#curl).

## Text files, pipes and accents

A text file you give certapi, or text you pipe into it, is UTF-8, or UTF-16 with a byte-order mark
(what Windows PowerShell's `>` writes). Anything else is refused with exit 3 and the file and line it
is on, so that an accent never reaches a server as a damaged character. Windows PowerShell 5.1's
`Set-Content` writes such a file unless it gets `-Encoding utf8`. Two things are taken as they are: the
bytes of a body file (`-d @file`, `-F field=@file`, `-T`), and the lines of a [`fuzz`](#fuzz) wordlist,
whose other bytes are requested as `%E9` and the like.

certapi writes UTF-8 to a file or a pipe. Windows PowerShell 5.1 reads what a program prints, and pipes
text into one, in other encodings, which costs the accents before certapi sees them. This line, typed
once or in `$PROFILE`, makes both UTF-8 (PowerShell 7 needs only the second assignment):

```powershell
$OutputEncoding = [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
```

## Exit codes

Script against these; they are stable.

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | The thing you asked about failed — a request failed, an assertion failed, a suite had a failing request, a diff differed under `--diff-fail`, a doctor stage broke |
| `2` | Usage error — an unknown option, a missing value, a combination that cannot work. Nothing was sent |
| `3` | Data error — a file that does not exist, a workspace that will not parse, a named request or chain that is not there. Nothing was sent |

The distinction is deliberate: **1 means the command worked and the answer was no**; 2 and 3 mean
the command never ran. A build script usually wants to treat those differently.

One exception: [`connections`](#connections) exits 3 when none of its requests got through, since
it has nothing to report.

---

## Shared option blocks

### Certificate options

Accepted by [`send`](#send), [`batch`](#batch), [`fuzz`](#fuzz), [`bench`](#bench), [`sse`](#sse),
[`ws`](#ws), [`mcp`](#mcp), [`serve`](#serve), [`token`](#token),
[`doctor`](#doctor) and [`connections`](#connections). [`run`](#run) and [`trust`](#trust) accept
every option here **except `--insecure`**: on `run` they apply only to a HAR replay, and on `trust`
only to `--from-url`.

| Option | Default | What it does |
|---|---|---|
| `--cert <thumbprint or subject>` | none | Client certificate from the Windows certificate store. Matches a full thumbprint, or part of the subject (`"CN=My Client"`, or just `my client`). Several matches that are all one subject from one issuer are a renewal beside the certificate it replaced: the newest is used (valid now, made for client authentication, latest expiry) and a note says which. Matches from different issuers need `--cert-issuer` or `--cert-serial` |
| `--store <location>` | `CurrentUser` | Which store to search. `LocalMachine` searches **both** the machine store and your own, because a machine certificate is normally used alongside personal ones |
| `--cert-file <path>` | none | Load the certificate from a file instead of the store: `.pfx`/`.p12`, or `.pem`/`.crt`. Mutually exclusive with `--cert`. An intermediate certificate in the file is not sent with it unless the Windows CA store has it too; a note names one that is missing and the command that imports it |
| `-E <file[:password]>` | none | curl's spelling: a certificate file with its password after the last colon (a drive letter's colon is not taken for one), or `CurrentUser\MY\<thumbprint>` / `LocalMachine\MY\<thumbprint>` for a store certificate, as curl's Windows build reads it. Not with `--cert` or `--cert-file` |
| `--cert-password <password>` | none | Password for a `.pfx`/`.p12`. Not used for PEM |
| `--key-file <path>` | none | The private key for a PEM certificate whose key is in a separate file |
| `--cert-issuer <name>` | none | Pick a store certificate by who issued it (a part of the issuer name, case-insensitive). Alone, or with `--cert` to narrow a subject two certificates share. Not with `--cert-file` |
| `--cert-serial <hex>` | none | Pick a store certificate by its serial number (colons and spaces are fine). Alone or with `--cert`. Not with `--cert-file` |
| `--cert-pin <pin>` | `CERTAPI_CERT_PIN` | Unlock a smart-card or HSM key ahead of the provider's prompt, so a headless job (CI, a scheduled task) is not stopped by a PIN dialog. CNG key-storage providers on Windows; the PIN is never stored or logged. A provider that refuses the property is noted and may prompt instead |
| `--insecure` | off | Accept any server certificate: expired, self-signed, wrong hostname. **This turns off the check that makes TLS meaningful** — prefer [`trust add`](#trust), which pins one host and leaves every other host verified |

`--cert-password` and `--key-file` belong to a certificate file, and `--cert-pin` to a certificate:
without one they are refused with a usage error.

**No certificate is a valid choice.** Every command here works without one; `certapi` is a general
API client that happens to be very good at mutual TLS. See
[Certificates & mTLS](06-Certificates-and-mTLS.md).

**Where the private key stays.** With `--cert` the key never leaves the Windows store — Windows
performs the handshake signature itself. That is why smart cards, hardware tokens and
non-exportable keys work.

A certificate that expires within fourteen days produces a warning naming the date, on every
command that resolves one. Fourteen days is enough notice to get a corporate renewal through a
ticket queue, which is the process the notice exists to start.

### Transport options

How a request reaches the server. Accepted by [`send`](#send), [`batch`](#batch), [`call`](#call), [`run`](#run), [`fuzz`](#fuzz),
[`bench`](#bench), [`crawl`](#crawl), [`mcp`](#mcp), [`serve`](#serve) and [`connections`](#connections);
[`tls`](#tls) takes the routing and TLS ones (it never uses a proxy).
[`sse`](#sse), [`ws`](#ws), [`signalr`](#signalr), [`mqtt`](#mqtt), [`browse`](#browse), [`token`](#token) and [`doctor`](#doctor) take the
[streaming subset](#transport-options-streaming-subset) instead.
On `serve` they hold for every connection to a site, WebSockets included, and `--sni` for every
site's handshake (a site's own `"sni"` wins). `serve` hands back each redirect and the bytes as the
site sent them, so it refuses `-L`/`--location`, `--max-redirs`, `--show-redirects`, `--compressed`
and `--http3` with a usage error.

#### Proxy

| Option | Default | What it does |
|---|---|---|
| `--proxy <url>` | system/PAC | Route through this proxy: `http://`, `https://`, `socks4://`, `socks4a://` or `socks5://`. **An SSH jump host works here** — `ssh -D 1080 user@jump`, then `--proxy socks5://127.0.0.1:1080` reaches whatever the jump host can reach with mutual TLS intact, because SOCKS relays bytes and never terminates TLS |
| `--no-proxy` | off | Ignore the system and PAC proxy and connect directly. **Also restores the full TLS diagnostics** — see the note below |
| `--proxy-user <user:password>` | none | Credentials for a proxy that authenticates. Credentials written into the `--proxy` URL (`http://user:pass@proxy:8080`) are used the same way, and the URL is never logged with them. Credentials that a profile or a saved request holds for its own proxy are not sent to a different one given with `--proxy` |
| `--noproxy <list>` | `NO_PROXY` | Hosts that bypass the proxy, comma-separated, `NO_PROXY`-style: `internal.corp`, `.corp`, `*.corp`, `10.0.0.0/8`, or `*` for everything; append `:port` to pin one port. This **narrows** `--proxy` or the system proxy, so it is not valid with `--no-proxy`, which already bypasses everything. Defaults to the `NO_PROXY` environment variable, which an explicit list overrides |

**Why a proxy changes what you can see.** Through a proxy the HTTP handler owns the tunnel's TLS, so
the negotiated protocol, the cipher, and whether your client certificate was actually presented are
not observable — the report says so rather than guessing. `--no-proxy` brings them back, and the
same applies to [`--wire`](#send), which needs the direct path.

#### Routing

Where the connection goes, separately from the URL — the URL's host still goes in the `Host`
header, the TLS server name and the certificate check.

| Option | Default | What it does |
|---|---|---|
| `--connect-to <host:port:host2:port2>` | none | Connect to `host2:port2` whenever the URL names `host:port`, as curl does. An empty part matches anything (`::10.0.0.5:` sends every host to 10.0.0.5, keeping the port); an IPv6 address goes in brackets. Repeatable; the first rule that matches wins. Unlike `--resolve` it can change the port and name another host, so it reaches one node behind a load balancer, a staging copy, or a tunnel on a local port. Not with a proxy |
| `--interface <ip\|adapter>` | the OS's choice | Send from this local address. An adapter's name or description (`Ethernet 2`, `Cisco AnyConnect`) picks its first address of the right family — for the machine with a VPN and a LAN where only one of them is allowed to reach the API. `--local-address` is the same option. Not with a proxy |
| `--unix-socket <path>` | none | Send the request over this Unix domain socket instead of TCP; the URL still gives the path and the `Host` header. Docker's engine API is the usual one: `certapi send http://localhost/v1.43/containers/json --unix-socket /var/run/docker.sock`. Windows 10 1803 and later have them too |
| `--named-pipe <name>` | none | Send the request over a Windows named pipe: `docker_engine`, or `\\server\pipe\name` for another machine. Docker Desktop's engine is `--named-pipe docker_engine` with `http://localhost/…`. A pipe that does not exist (Docker is not running) is an error at once; one that is busy is waited for. Not with `--unix-socket`, a proxy, `--connect-to`, `--resolve` or `--interface` |
| `--proxy-header "k: v"` | none | Send this header to the proxy on the `CONNECT` that opens an `https://` tunnel, and never to the site: the proxy that wants a tenant id, a routing key, or a token in a header of its own. Repeatable. Needs an explicit `http://` `--proxy`; for `http://` URLs, which are not tunnelled, the header goes on the proxied request |

#### Redirects

| Option | Default | What it does |
|---|---|---|
| `--no-redirect` | off | Do not follow 3xx responses; report the redirect itself |
| `-L, --location` | on | Follow redirects — the default, accepted so a curl habit does not fail. Not with `--no-redirect` |
| `--max-redirs <n>` | `20` | How many hops to follow before giving up |
| `--show-redirects` | off | On `send`, `call`, `curl`, `run` and `graphql`: print the hop chain to stderr, each hop with its own status and timing. A request that "takes two seconds" is often four hops of five hundred milliseconds, and the destination is innocent |

#### Protocol

| Option | Default | What it does |
|---|---|---|
| `--http1.1` | negotiated | Pin the request to HTTP/1.1 |
| `--http2` | negotiated | Pin the request to HTTP/2. Required by [`--frames`](#send) |
| `--http2-prior-knowledge` | off | Speak HTTP/2 from the first byte, without TLS or an upgrade — `h2c` with prior knowledge, for a plaintext gRPC or HTTP/2 backend. The same pin as `--http2` on an `http://` URL |
| `--http3` | negotiated | Pin the request to HTTP/3 (QUIC, over UDP). Needs Windows 11 or Server 2022 or later, and `msquic.dll` (part of each release) beside `certapi.exe`; without it the request is refused with a message saying where to put it. **Cannot** be combined with a proxy or `--resolve`, and the command refuses the combination rather than silently ignoring one of them |
| `--no-decompress` | off | Relay compressed bytes exactly as received instead of decoding `gzip`/`deflate`/`br`. What you want when the *encoding* is the thing under test |
| `--compressed` | on | Decompress responses — the default, accepted for curl habits. Not with `--no-decompress` |
| `--resolve <host:port:ip>` | none | Pin a hostname to an address — test one node behind a load balancer, or an endpoint whose DNS is not updated yet. Repeatable. Not valid with a proxy, which does its own resolving |

Each version pin is **exact**: a server that cannot speak it fails loudly rather than quietly
downgrading, because a silent downgrade would make the flag useless for testing the thing it names.

#### Revocation

| Option | Default | What it does |
|---|---|---|
| `--revocation <mode>` | `none` | Whether to check that the server's certificate has not been revoked by its issuer. `none` — no checking. `offline` — cached certificate revocation lists only. `online` — may fetch a fresh list or query an OCSP (Online Certificate Status Protocol) responder |
| `--revocation-strict` | off | Make an *undeterminable* status fatal. Needs `--revocation offline` or `online` |

**Why undeterminable is not fatal by default.** On a corporate network the revocation endpoint is
very often blocked, so "status unknown" is the ordinary case rather than a signal. It is reported
either way. `--insecure` overrides both, and says so when it does.

#### Trust and TLS

| Option | Default | What it does |
|---|---|---|
| `--ca-file <pem>` | none | Trust the root certificate(s) in this file for this run, on top of the Windows store. Repeatable; a PEM bundle with several certificates is fine; DER is accepted. For the network whose TLS-intercepting proxy re-signs every site with a private CA that is handed out as a file: narrower than `--insecure`, which trusts anything. A chain ending in one of these roots is accepted the way a store-trusted chain is; a name mismatch and an expired certificate are still refused, and a revoked one is when `--revocation` is on. Profile key `caFile` (a path or a list, relative to the config file) |
| `--pinnedpubkey <sha256//base64;…>` | none | Accept the server only if its public key is one of these: the SHA-256 of the certificate's SubjectPublicKeyInfo, base64, in curl's `sha256//…` form, several separated by `;`. The pin is checked **as well as** the ordinary validation, never instead of it (with `--insecure`, the pin is the only check). [`tls`](#tls) prints the value for each certificate in a chain. A pin survives a certificate renewed with the same key, unlike a thumbprint |
| `--tls-min <1.2\|1.3>` | OS default | Refuse to negotiate below this TLS version. `1.3` proves a server — or a middlebox in front of it — really speaks it. Profile key `tlsMin`. curl's `--tlsv1.2` / `--tlsv1.3` mean the same |
| `--connect-timeout <s>` | none (`serve`: 15 s for the name lookup and for each address) | A separate budget for connecting: the TCP connect, a proxy tunnel and the TLS handshake. On a network that blackholes unknown hosts this turns a 100-second hang into "unreachable" in seconds. Decimals are fine (`1.5`). Profile key `connectTimeout` |
| `--sni <name>` | the URL's host | Send a different server name in the TLS handshake. Direct connections only — a proxy tunnel's TLS is negotiated by the HTTP stack from the URL, so `--sni` with any proxy that applies (explicit, PAC, system or environment) is refused, and so is `--sni` with `--http3`. The server's certificate is then checked against the name sent, so a certificate that names only the URL's host needs a pin or `--insecure` |
| `--pac <url\|file>` | the machine's | Decide the proxy for each URL with this PAC script, through WinHTTP's own engine, when the machine's configured PAC is not the one the job needs. Windows only |
| `--no-env-proxy` | off | Ignore `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` from the environment and use the machine's proxy settings — for the shell whose stale variables point at a proxy that is no longer there |
| `--offline` | off | Touch nothing on the network but the request itself: no AIA chase, no online revocation (`--revocation online` is refused), and `doctor` skips its internet probe. The proxy decision is unchanged: add `--no-proxy` or `--proxy` when WPAD or a PAC script must not be fetched either. For the air-gapped network, and for proving a request needs nothing it should not |
| `-4` / `-6` (`--ipv4` / `--ipv6`) | both | Dial only IPv4 or only IPv6 on direct connections, for the host whose AAAA record resolves but whose IPv6 route does not |

**Not supported: a proxy that requires a client certificate.** `--proxy https://…` reaches the proxy
in plaintext and a proxy that demands mutual TLS of its own cannot be answered; .NET's HTTP stack
has no way to present a certificate to a proxy. Use a SOCKS tunnel (`ssh -D`) or a proxy that
authenticates with credentials instead.

**Which proxy applies, and in what order.** The `HTTPS_PROXY`/`HTTP_PROXY` and `NO_PROXY`
environment variables are read first (that is .NET's rule), then the system proxy from Internet
Options (static, WPAD or PAC). `--proxy` replaces both; `--no-proxy` ignores both; `--noproxy`
narrows whichever is in play. `certapi proxy <url>` shows the answer of each engine.

#### Retries

| Option | Default | What it does |
|---|---|---|
| `--retry <n>` | `0` | Retry a failed request up to *n* times |
| `--retry-on <codes>` | `429,502,503,504` | Comma-separated statuses that earn a retry |
| `--retry-delay <ms>` | `500` | The first backoff delay. It doubles each attempt with ±10% jitter, capped at 30 seconds. A `Retry-After` header from the server overrides the calculation entirely |
| `--retry-unsafe` | off | Also retry `POST` and `PATCH`. By default only `GET`/`HEAD`/`OPTIONS`/`PUT`/`DELETE` are retried, **because re-sending a POST nobody confirmed can charge a card twice** |
| `--no-retry-transport` | off | Do not retry connection failures and timeouts, which are otherwise retried whenever `--retry` is on |

With or without these options, a `GET`, `HEAD`, `OPTIONS` or `TRACE` may go out again, up to three
times, when the server closes the connection without answering: .NET's HTTP stack does that by itself.
Every other method is sent once, with a body or without one.

### Transport options (streaming subset)

[`sse`](#sse), [`ws`](#ws), [`token`](#token), [`doctor`](#doctor) and `trust add --from-url` accept
**only** the proxy, revocation and trust options: `--proxy`, `--no-proxy`, `--proxy-user`,
`--noproxy`, `--no-env-proxy`, `--offline`, `--revocation`, `--revocation-strict`, `--ca-file`,
`--tls-min` (and curl's `--tlsv1.2` / `--tlsv1.3`), `--connect-timeout`.

Redirects, version pins and retries are deliberately **not** accepted there, and passing one is a
usage error rather than a silent no-op: a stream re-subscribe has side effects a retry must not
hide, and quietly accepting a flag a command ignores is a worse failure than refusing it.

### Variable options

Accepted by [`send`](#send), [`run`](#run), [`fuzz`](#fuzz) and [`bench`](#bench). See
[Environments & Variables](09-Environments-and-Variables.md).

| Option | Default | What it does |
|---|---|---|
| `--env <name>` | none | The environment whose `{{variable}}` values apply. Without it no environment does, the active one included (a [chain](#run) uses the one it was saved with) |
| `--var k=v` | none | Override or add one variable. Repeatable, and beats the environment |
| `--workspace <file>` | live state | Read environments and saved requests from a workspace file instead of your own live workspace. Lets a machine with nothing saved run someone else's suite |
| `--strict-vars` | off | An unresolved `{{token}}` becomes an error instead of a warning. What CI wants: a typo should fail the build, not silently send the literal text `{{token}}` |

`{{env:NAME}}` reads from the **process environment** rather than the workspace, so a credential in
a CI job is never written to disk, an export, or source control.

---

## send

```
certapi send <url> [options]
certapi send --url <url> [options]
```

One request. The body goes to stdout, everything else to stderr, so `certapi send … | jq` works.

Accepts the [certificate](#certificate-options), [transport](#transport-options) and
[variable](#variable-options) blocks.

### Request

| Option | Default | What it does |
|---|---|---|
| `-X, --method <m>` | `GET` | HTTP method. Any method the server accepts, not a fixed list |
| `-I, --head` | off | Send `HEAD` and print the status line and headers. Not with another `-X` |
| `-H, --header "k: v"` | none | Add a header. Repeatable. A `Host` header is only what the server reads: the TLS server name and the certificate check stay the URL's (`--sni` changes the name). A redirect to another origin goes without it, and without every header that carries a credential: `Authorization`, `Cookie`, `X-Api-Key` and the others an [archive redacts](#capturing-the-exchange). From `http` to the `https` address of the same host, a key header such as `X-Api-Key` goes along |
| `-e, --referer <url>` | none | Set the `Referer` header |
| `-A, --user-agent <ua>` | .NET's | Set the `User-Agent` header |
| `--origin <origin>` | none | Send `Origin: <origin>`, as a page on that origin would (a path typed after it is dropped), and print on stderr whether a browser there could read this response — without credentials and with them — which headers a script could read, and whether a preflight would come first. The exit code is not affected; [`cors`](#cors) checks the preflight too and makes the verdict the exit code |
| `--query name=value` | none | Add a query parameter to the URL, percent-encoded, after any query the URL already has. Repeatable; `name` alone sends `name=` |
| `-d, --data <body>` | none | Request body; `-d @file` reads it from a file. Implies POST unless `-X` says otherwise (as in curl) |
| `--data-urlencode <part>` | none | One form field, percent-encoded for you, as curl does: `content`, `=content` (both just the encoded content), `name=content` (the name as written, the content encoded; of a `{{variable}}`, its value is), `@file` and `name@file` (the file's text, encoded). Repeatable, joined with `&` after any `-d`; implies POST and `application/x-www-form-urlencoded`. With `-X GET` and no body, use `--query` instead |
| `-b, --cookie <cookies\|file>` | none | Send cookies: a `name=value; name2=value2` string, or the path of a **Netscape cookie file** (what `curl -c`, browser exporters and `yt-dlp` write), from which the cookies for this URL's host, path and scheme that have not expired are sent, `#HttpOnly_` lines included. Read-only: to save what the server sets as well, use `--cookie-jar` |
| `--data-file <path>` | none | Read the body from a file instead, without interpreting a leading `@` — for a body too large or too awkward to quote on a command line. Implies POST unless `-X` says otherwise. curl's `--data-binary @file` is the same. With `-G` the file's text goes into the address |
| `--data-raw <body>` | none | A body taken as written: a leading `@` is part of it, not a file. Not with `-d` |
| `-T, --upload-file <path>` | none | Send the file with `PUT` (another `-X` still wins), as curl does |
| `-G, --get` | off | Put the `-d` and `--data-urlencode` data in the URL's query instead of the body, and send `GET`, as curl does. `-d @file` puts the file's text there, without its line breaks |
| `-F, --form name=value` | none | A `multipart/form-data` field. `name=@path` uploads a file; `name=@path;type=<ct>;filename=<name>` sets that part's content type and the name it is sent under. Repeatable, implies POST, and mutually exclusive with `-d` |
| `--graphql <query>` | none | Send a GraphQL query as a correctly formed `{query, variables}` POST |
| `--gql-variables <json>` | none | A JSON object of GraphQL variables to go with it |
| `--content-type <ct>` | `application/json` (`application/octet-stream` for a binary body file) | The body's content type. Ignored for `-F`, which sets its own. A `-H "Content-Type: …"` sets it too, as in curl; `--content-type` wins. Without a body, `-H "Content-Type: …"` is still sent and `--content-type` is not |
| `--timeout <seconds>` | `100` | How long to wait for the whole exchange. Decimals are fine (`1.5`) |

A body file that is text — UTF-8, or UTF-16/32 with a byte-order mark — is sent as text, with `{{variables}}` resolved and `application/json` as the default content type. Any other file — an image, an archive, a signed payload — is sent **byte for byte**, with `application/octet-stream` unless `--content-type` says otherwise, and nothing in it is changed. `--har` records such a body base64-encoded (`"encoding": "base64"` on `postData`), and so does `serve --record`. A `-F` form is recorded with the contents of its files, up to 32 MB; a field with a secret's name is redacted.

### Authentication

| Option | Default | What it does |
|---|---|---|
| `--bearer <token>` | none | Send `Authorization: Bearer <token>`. An `Authorization` header typed with `-H` wins over this and over `-u` |
| `-u, --basic <user:password>` | none | Send `Authorization: Basic …`, encoded for you. Credentials in the address (`https://user:password@host/`) do the same when no other sign-in is given |
| `--digest` | off | Answer the server's HTTP Digest challenge (RFC 7616, MD5 or SHA-256) with the `--basic` user and password, instead of sending them as Basic. The password never travels, only the origin you named is answered, and a Basic challenge is never answered with it. curl's spelling |
| `--aws-sigv4 <aws:amz[:region[:service]]>` | none | Sign the request with AWS Signature Version 4, curl's spelling. The access key id and secret come from `-u key-id:secret`, or from `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` (with `AWS_SESSION_TOKEN` for temporary credentials); a typed `X-Amz-Security-Token` header is signed too. A region or service left out is read from an `*.amazonaws.com` host; one that does not say it, such as `bucket.s3-accelerate.amazonaws.com`, needs it typed. Only the origin you named is signed: a redirect elsewhere goes unsigned |
| `--hmac <secret>` | none | Sign the request with an HMAC: a template you describe with `--hmac-sign`, or a standard format with `--http-signature`. Only the origin you named is signed. `{{variables}}` resolve in the secret, so it can come from an environment |
| `--hmac-sign <template>` | none | The string to sign. Placeholders: `{method}` `{path}` `{query}` `{sortedQuery}` `{pathAndQuery}` `{url}` `{host}` `{scheme}` `{timestamp}` `{timestampMs}` `{isoTimestamp}` `{httpDate}` `{nonce}` `{uuid}` `{body}` `{bodySha256}` `{bodySha256Base64}` `{bodySha512}` `{bodyMd5}` `{bodyMd5Base64}` `{contentType}` `{contentLength}` `{keyId}` `{header:Name}`; `\n`, `\t` and `\\` are escapes. An unknown placeholder stops the send before anything goes out |
| `--hmac-header <Name: value>` | `X-Signature: {signature}` | Where the signature goes; the value may also use `{keyId}`, `{timestamp}` and `{nonce}` (e.g. `Authorization: HMAC {keyId}:{signature}`) |
| `--hmac-set <Name: value>` | none | Another header to send, filled before signing so the template can sign it too (`X-Timestamp: {timestamp}`, `X-Nonce: {nonce}`). Repeatable; one clock and one nonce serve the whole send |
| `--hmac-alg <alg>` | `sha256` | `sha256`, `sha384`, `sha512` or `sha1` |
| `--hmac-encoding <enc>` | `hex` | The signature as `hex`, `base64` or `base64url` |
| `--hmac-key-id <id>` | none | The key id: `{keyId}` in a template; required by `--http-signature` |
| `--hmac-secret-encoding <enc>` | `utf8` | How the secret is written: `utf8`, `base64` or `hex` |
| `--http-signature <rfc9421\|cavage>` | none | Sign as **HTTP Message Signatures** (RFC 9421, `hmac-sha256`: `Signature-Input` and `Signature`) or the older **HTTP Signatures** draft (`Signature: keyId=…,algorithm=…,headers=…,signature=…`), with `--hmac` and `--hmac-key-id`. A covered `Content-Digest` (RFC 9421), or `Date` and `Digest` (draft), is added when the request lacks it |
| `--hmac-components "<c> …"` | see text | What an `--http-signature` covers, space-separated: `@method` `@authority` `@path` `@query` `@target-uri` `@scheme` `@request-target` and header names (RFC 9421), or `(request-target)` and header names (draft). Default: method, authority, path, query, and `content-type` with a body digest when there is a body (RFC 9421); `(request-target) host date` and `digest` with a body (draft) |
| `--windows-auth` | off | Windows Integrated Authentication (Negotiate/NTLM) as your signed-in account. Aliases: `--ntlm`, `--negotiate` |
| `--windows-user <DOMAIN\user>` | signed-in | Use explicit Windows credentials instead of single sign-on |
| `--windows-password <password>` | none | The password to go with `--windows-user` |
| `--no-auto-token` | off | Turn off automatic bearer-token capture and reuse, and captured-cookie attachment, for this send |

**Automatic tokens.** A bearer token found in a response — `access_token`, `id_token`, `token`,
`accessToken`, `jwt`, or an `X-Auth-Token`/`X-Access-Token` header — is captured and scoped to that
host. Later sends to the same host attach it automatically, **unless** you pass explicit auth, which
always wins: an `Authorization` header, `--bearer`, `-u`, `--digest`, Windows authentication,
`--aws-sigv4`, or an `--hmac` signature that goes into the `Authorization` header (a token is sent
beside a signature in another header). An `Authorization` header from a
[profile](27-Configuration.md) gives way to these too. Captured tokens are encrypted at rest for your
Windows user.

### Addresses

| Option | Default | What it does |
|---|---|---|
| `--all-ips` | off | Send once per address the host resolves to and compare the results, one row each. The answer to "one of the load balancer's nodes is broken and I don't know which". `-4` or `-6` keeps to the addresses of that kind, and `--resolve` entries for the host are the addresses to use. An option that describes a single response is refused (exit 2): `--assert`, `--capture`, `--diff`, `--json`, `--select`, `--until`, `-o`, `-O`, `-D`, `-w`, `-i`, `--pretty`, `--cassette`, `--wire`, `--frames`, `--timing`, `--max-size` and `--max-filesize` |

### Capturing

| Option | Default | What it does |
|---|---|---|
| `--capture var=path` | none | Save a value out of the response into an environment variable. `path` is a JSON body path (`access_token`, `data.token`) or `header:Name` for a response header. It is saved in the environment `--env` names, or the workspace's active one. Exits 1 when the response does not have the value or it could not be saved. Repeatable. See [Capturing Values](12-Capturing-Values.md) |
| `--cookie-jar <file>` | none | Load cookies from this file before the send and save every cookie the response (and each redirect hop) set back into it — a scripted multi-step login carries across invocations, like curl's `-b`/`-c` in one flag. Plain JSON; created on first use; session cookies kept, expired ones dropped. `--watch` and `--all-ips` save it as well |

### Testing

| Option | Default | What it does |
|---|---|---|
| `--assert "<expr>"` | none | Check the response and exit 1 if it fails. Repeatable |

Assertion syntax:

```
status == 200          status < 300           time < 500
header <name> contains <value>                body <jsonpath> exists
body-text matches <regex>                     body <jsonpath> schema @<file>
cors <origin> allowed     cors <origin> credentials     cors <origin> blocked
```

Operators: `==` `!=` `contains` `matches` `exists` `!exists` `<` `>` `schema` (`body $ schema …` checks the whole body).

`cors <origin> …` judges the response the way a browser on that origin would: `allowed` (a page
there can read it), `credentials` (also when sent with cookies or the client certificate — what a
mutual-TLS API needs, because a browser presents the certificate only on a credentialed request) or
`blocked`; `!=` before the outcome negates it. The request is sent with `Origin: <origin>` unless
it already names one, in `send` and `run` alike. It checks the response only; [`cors`](#cors)
also checks the preflight.

### Diff

| Option | Default | What it does |
|---|---|---|
| `--diff <baseline>` | none | Compare the response against a baseline and print what changed. The baseline is a `.har` file, a `.json` response file (the envelope `--json` writes), or the literal `known-good` — the stored response of the matching saved request. The values of credential headers are hidden, and one that the baseline holds only as `[redacted]` is not compared |
| `--diff-fail` | off | Exit 1 when anything differs. The CI form |
| `--diff-ignore <path>` | none | A JSON path to ignore, e.g. `data.timestamp`. Repeatable; a trailing `*` on a segment matches by prefix |
| `--diff-ignore-header <name>` | none | One more header to ignore, on top of the volatile defaults. Repeatable |

Volatile headers are ignored by default: `Date`, `Set-Cookie`, `ETag`, `Age`, `X-Request-Id`,
`X-Correlation-Id`, `Server-Timing`. When both sides are JSON the diff is **structural** and names
each changed path; otherwise it falls back to a one-line text summary, and for binary it reports
size and equality only.

### Output

| Option | Default | What it does |
|---|---|---|
| `-o, --output <file>` | stdout | Write the body to a file. `-o -` writes all of it to stdout, even to a console window |
| `-O, --remote-name` | off | Write the body to a file named as the URL's last path segment, in the current folder. Not with `-o` |
| `-i, --include` | off | Print the status line and headers before the body |
| `-w, --write-out <format>` | none | After the transfer, print `format` to stdout with curl's `%{variables}` filled in: `http_code` (`response_code`), `http_connect`, `method`, `scheme`, `url`, `url_effective`, `redirect_url`, `num_redirects`, `num_retries`, `content_type`, `size_download`, `size_header`, `size_request` (the body; curl counts the headers too), `speed_download`, `time_namelookup`, `time_connect`, `time_appconnect`, `time_pretransfer`, `time_starttransfer`, `time_total` (seconds, six decimals), `ssl_verify_result`, `tls_version`, `filename_effective`, `errormsg`, `exitcode`, `%{header{Name}}` for a response header, and `%{json}` for all of them as one object. `\n`, `\t` and `\r` are escapes; `@file` reads the format from a file. A variable it does not know is a usage error that lists the ones it does. `-w '%{http_code}\n' -o /dev/null`-style status checks work as in curl |
| `--max-filesize <size>` | none | Refuse a response body larger than this — `500k`, `10m`, `1g` or bytes. Nothing is kept or written; the send fails (exit 1) with a message giving the cap. For the endpoint that sometimes answers with a gigabyte you did not want |
| `-r, --range <range>` | none | Ask for part of the body: `0-499`, `500-`, `-500` (the last 500 bytes), or several, comma-separated. Sent as `Range: bytes=…`; the server answers 206 with the part, or 200 with all of it if it ignores ranges |
| `-C, --continue-at <offset\|->` | none | Resume a download into the `-o` file: `-` continues from the file's current size, a number from that byte. A 206 appends the rest; a 200 (the server ignored the range) rewrites the file from the start, saying so; a 416 for a file that is already whole leaves it alone. Any other answer, or a 206 for another part than the one asked for, leaves the file as it is and exits 1. Needs `-o <file>` |
| `--pretty` | off | Pretty-print the body: JSON and XML reformatted, binary as hex |
| `--json` | off | Print a JSON result envelope — status, headers, timing, body — instead of the raw body. A body too large for one JSON string (166 million characters; binary is written as base64, so about 125 MB of it) is left out: `notes` says so, and the exit code is 1. `-o` saves such a body |
| `-f, --fail` | off | Exit 1 when the HTTP status is 400 or higher |
| `-D, --dump-header <file>` | none | Write the response status line and headers to a file, or to stdout with `-D -`. A file that cannot be written is an error (exit 1) after everything else was printed |
| `--select <path>` | none | Extract a JSON value by dotted path (e.g. `data.items[0].id`); exits 1 if the path is missing or the body is not JSON |
| `--raw` | off | With `--select`, print JSON string values without surrounding quotes |
| `--max-size <bytes>` | unlimited | Exit 1 if the response body exceeds this many bytes |
| `--dry-run` | off | Resolve variables, profile defaults, certificate, headers, proxy decision, and URL and print the request without contacting the network. Credential header values are masked and credential query values in the URL are redacted |
| `--until <expr>` | none | Poll until the assertion expression passes (same syntax as `--assert`), reusing pooled connections |
| `--interval <seconds>` | `2` | Delay in seconds between `--until` or `--watch` attempts |
| `--max-wait <seconds>` | `60` | Maximum total wait time for `--until` before failing with exit 1 |
| `--watch <seconds>` | none | Repeat the request every `<seconds>` seconds until Ctrl+C, one status line each time, with the `--select` value behind it. The options [`--all-ips`](#addresses) refuses are refused here as well, except `--select`, and so are `--all-ips`, `--fail`, `--har`, `--show-redirects` and `--max-wait` |
| `--warm` | off | Route the request through a running `certapi daemon` over a user-scoped Windows named pipe to reuse warm HTTP/2+3 connections and unlocked certificates (also enabled by `CERTAPI_WARM=1`). The request takes the route it would take without `--warm`: when the daemon was started with other proxy variables than this shell has, the request body is larger than about 50 MB, or `--timeout` is not a whole number of seconds, it is sent directly and a note says so. What the daemon cannot do is sent directly without a note: a certificate from a file, `--ca-file`, pinned servers, proxy and routing options, forms, signing, a cookie jar, `--wire`, `--timing` and `--trace` |
| `--warm-pipe <name>` | per-user default | Override the named pipe name used with `--warm` |
| `-q, -s, --quiet` | off | No metadata line on stderr |
| `-S, --show-error`, `-#, --progress-bar` | — | Accepted for curl habits and change nothing: errors are always shown, and no progress meter is drawn |
| `--timing` | off | Where the time went, on stderr: `timing: dns 2.1 ms · connect 1.4 ms · tls 14 ms · wait 31 ms · first byte 52 ms · download 1.0 ms · total 54 ms`. A phase that did not happen is left out (`tls` on plain HTTP, `dns` for an IP address, all three on a reused connection, which says `connection reused`). Through a proxy, `connect` is to the proxy and `tls` is the handshake with the site inside the tunnel. After redirects or retries the phases describe the last request. With `--json` the same numbers are a `timing` object in the envelope (`dnsMs`, `connectMs`, `tlsMs`, `waitMs`, `firstByteMs`, `downloadMs`, `totalMs`, `reused`, `requests`). Printed even with `--quiet`. Not with `--all-ips` |

**To a console window**, `send` prints only what a console can draw. A binary body is not printed
(`note: the body is binary (2.4 MB, application/pdf), so it was not printed to the console`), and a
text body stops after 1 MB, with a note on stderr saying how large it was. `--pretty` shows the
first 64 KB of a binary body as hex and the first 1 MB of formatted text, and prints a body over
4 MB as received instead of formatting it. A console draws every byte it is given, so a large
export keeps the window busy for as long as that takes, and on a remote desktop the whole session
with it. Binary bytes include control codes that change the console's own state. Redirected
output (`> file`, a pipe), `-o <file>` and `-o -` get every byte. `--json` is never cut. Before
1.96.0, `-o -` wrote a file named `-`; write `-o ./-` for that now.

### Capturing the exchange

> **What an archive redacts, and what it cannot.** Credential *headers*, credential-looking query
> parameters, a password in a URL's `user:password@` prefix, and credential fields of a request body
> (a password, a token, a key or a secret in a form, JSON or XML) are all redacted by default, so an
> archive is safe to attach to a ticket. A JSON body with such a field is written out indented.
> **Response bodies are stored verbatim**, because they are
> the thing a replay serves and a diff compares — so a server that echoes your request back, or a
> login endpoint that returns a token, puts that value in the archive. Redacting bodies would make
> `mock --har`, `serve --replay` and `run --diff-har` useless, so the honest answer is that this is
> the one place to look before sharing a capture of an authentication flow.

| Option | Default | What it does |
|---|---|---|
| `--har <file>` | none | Write the request and response — and every redirect hop — as an HTTP Archive file when the command finishes. A body too large for one JSON string is left out, with the reason in its entry; a file that cannot be written is an error (exit 1) after everything else was printed |
| `--har-include-secrets` | off | Keep the credentials in that archive, which are redacted by default: the values of credential headers — `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `X-Auth-Token`, and any header named like a token, secret, password, key (`Ocp-Apim-Subscription-Key`, `X-Functions-Key`), session or credential (CORS `Access-Control-*` headers, `WWW-Authenticate`, and keys that open nothing, such as `Idempotency-Key`, are never redacted) — credential-looking query parameters, credential fields in a request body, and a `user:password@` prefix in any recorded URL. See the note above on what redaction does **not** cover |
| `--cassette <file>` | none | Append this exchange to a redacted `.certsnap` time-travel cassette archive. One that cannot be updated is an error (exit 1) after everything else was printed |
| `--wire` | off | Print the **plaintext bytes** of the exchange: the request exactly as it was framed and the response exactly as it arrived, with hex and ASCII side by side for anything that is not text |
| `--wire-file <path>` | stdout | Write that transcript to a file instead. Exits 1 when it could not be written |
| `--wire-include-secrets` | off | Keep credential header values in it. The header *name* is kept either way |
| `--frames` | off | Read the same capture as HTTP/2 frames instead of bytes — type, stream, flags, SETTINGS values, window updates, and `GOAWAY`'s error code and debug data. Implies `--wire`, and needs `--http2` |

**`--wire` and `--frames` are direct-connection only.** Through a proxy, or on HTTP/3, the TLS
belongs to the HTTP handler and there is no plaintext stream to read — the command says so in one
line and sends the request normally rather than printing nothing. This is also the one thing a
packet capture cannot give you on an encrypted connection without its keys, and it needs no driver
and no administrator rights, because the tool is one end of the connection. See
[Troubleshooting](23-Troubleshooting.md#seeing-the-actual-bytes---wire).

### Watching the network stack

`--trace` and its options work on **every** command, not only `send`:

| Option | Default | What it does |
|---|---|---|
| `--trace` | off | Report .NET's own networking events as they happen: DNS resolution, TCP connect, TLS handshake, connection established, request lifecycle |
| `--trace-filter <substrings>` | none | Keep only lines containing any of these, comma-separated. It is genuinely a firehose |
| `--trace-file <path>` | stderr | Write the trace to a file instead |
| `--trace-verbose` | off | Add the runtime's *internal* diagnostics: far more detail, far less stable. Useful, never something to parse |
| `--trace-include-secrets` | off | Keep credential values in event payloads, redacted by default. Needs `--trace`, or one of the options above that turns it on |

The trace is redacted by default: every credential header line in an event (`Authorization`, `Cookie`, `Set-Cookie`, a token or a key) loses its value and keeps its name, and a URL in an event loses its `user:password@` and any credential-named query value (`access_token`, `sig`, `code`, …). `WWW-Authenticate` and `Proxy-Authenticate` are kept, because a failing proxy or SSO handshake is what a trace is read for.

**A reused connection emits no `ConnectStart` and no `HandshakeStart` at all** — that absence is the
signal, and the quickest way to see whether pooling is working. Two honest limits: the trace is
**process-wide**, so under `mock` or `serve` you will also see that server's own accepts; and it is
not packet capture, which needs a driver and administrator rights this tool deliberately never
requires.

---

## curl

```
certapi curl <curl arguments…>
certapi curl "curl -sS -H 'Accept: application/json' https://api.example.com/v1/me"
```

Runs a curl command as curl would read it, through [`send`](#send). Paste it as it is, with or
without the leading `curl` (or `curl.exe`), as one quoted argument or as separate ones. A single
argument is split the way a shell would: bash quoting, `\` and cmd `^` line continuations, and the
`^"` quoting of a browser's "Copy as cURL (cmd)". Options typed after the quoted command are
added to it: `certapi curl "curl …" --timing`. A backslash in a Windows path is kept, so
`-E C:\certs\me.pfx` and `--cacert certs\ca.cer` work unquoted; one before a space, a quote or `$`
escapes it, as in bash.

Everything `send` does applies — the Windows certificate store, pinning, `--timing`, `--debug` —
and certapi's own options can be added to the pasted command (`--assert`, `--pretty`, `--json`).
Where curl and `send` differ, curl's meaning is kept:

| curl | What `certapi curl` does |
|---|---|
| no `-L` | Redirects are not followed (`--no-redirect`); `-L` / `--location` follows them |
| `-X <method>` with `-L` | The method is kept on every hop. After a 301, 302 or 303 the body is left out (a `-T` upload's only after a 303); `send` goes on with `GET` there. A running [`daemon`](#daemon) is not used for such a command |
| `-d`, `--data`, `--data-ascii`, `--data-urlencode` | A form body: `application/x-www-form-urlencoded` unless a `Content-Type` header (or `--content-type`) says otherwise. Several are joined with `&` |
| `-d @file` | The file's bytes without its line breaks, as curl reads it |
| `--data-binary @file` | The file byte for byte |
| `-F` / `--form` | `;type=` and `;filename=` belong to the part, whether it is text or a file; `name=<file` sends the file's contents as a plain field; `--form-string` takes the value as written |
| `-T <file>` | `PUT`. A URL that ends in `/` gets the file's name added, and no `Content-Type` is sent unless a header names one |
| `user:password@` in the URL | Basic auth, unless `-u` or an `Authorization` header is given |
| `-H "Name:"`, `-H "Name;"` | The header left out, or sent empty |
| `--url-query` | Added to the URL's query |
| `--data-raw` | Literal: a leading `@` is part of the body |
| `--json <data>` | The data, with `Content-Type: application/json` and, unless one was given, `Accept: application/json` |
| `-G` / `--get` | The data in the query, `GET` |
| `-E` / `--cert <value>` | A file (`.pfx`/`.p12`/`.pem`, `file:password`), `CurrentUser\MY\<thumbprint>` / `LocalMachine\MY\<thumbprint>` as curl's Windows build reads it, or — when it is not a file — a store lookup by thumbprint or subject. `--pass` is the password; `--cert-type` and `--key-type` are ignored (the file says what it is) |
| `-f` / `--fail` | Exit 1 on a status of 400 or more, and the body of that response is left out; `--fail-with-body` prints it, as `send -f` does |
| `-c` / `--cookie-jar <file>` | Cookies saved to the file (read from it as well, as `send` does) |
| `--retry <n>`, `--retry-delay <seconds>` | The delay is in seconds, decimals included, and 408 and 500 are retried as well, unless `--retry-on` names the statuses. Two things stay as in `send`: the delay doubles after each attempt, up to 30 seconds, and `POST` and `PATCH` are retried only with `--retry-unsafe` |
| `-v` / `--verbose` | certapi's diagnostics on stderr (`--debug`) |

With `-L`, a redirect to another origin goes without every header that carries a credential, as in
`send`. curl itself holds back only `Authorization` and `Cookie`, and sends an `X-Api-Key` on.

Anything else is `send`'s option of the same name, so a curl option certapi does not have is
reported rather than ignored. `--debug` logs the `send` command the paste became. Exit codes are
`send`'s.

```powershell
certapi curl "curl -fsSL https://api.example.com/health"
certapi curl curl -X POST https://api.example.com/login -d user=me -d pass=secret
certapi curl -sS -E "CurrentUser\MY\3f1c…" https://mtls.example.com/whoami --timing
```

---

## token

```
certapi token [options]
certapi token inspect [<jwt-or-origin>] [--workspace <file>] [--json]
```

Fetch an OAuth 2.0 access token, or inspect a JWT offline without sending it to an external site (`certapi token inspect` accepts a raw JWT, a stored workspace origin, or no argument to list all captured workspace tokens). By default a fetched token is printed to stdout; `--save` stores it so
later [`send`](#send) calls attach it automatically.

Accepts the [certificate](#certificate-options) and
[streaming transport](#transport-options-streaming-subset) blocks — the token endpoint itself often
requires mutual TLS, and one pinned with [`trust add`](#trust) needs no `--insecure`.

A redirect from the token endpoint is never followed, because the request body carries the secret:
the command fails and names where the redirect pointed.

### Grant type

| Option | Default | What it does |
|---|---|---|
| `--grant client_credentials` | **default** | Machine-to-machine: a client id and secret |
| `--grant password` | | Resource-owner password, with `--username` and `--password` |
| `--grant refresh` | | Exchange a `--refresh-token` for a fresh access token |
| `--grant device` | | Device-code flow (RFC 8628): prints a verification URL and code, then polls until you approve it in a browser **anywhere** — the answer when the machine running this has no browser, or when sign-in needs a phone. Needs `--device-url` and `--client-id`; Ctrl+C abandons the wait |
| `--grant code` | | Browser sign-in: the authorization-code grant with PKCE (S256) and a state check. Opens your browser at `--authorize-url`, catches the redirect on `http://127.0.0.1:<port>/` (register that redirect URI with the identity provider; most accept any loopback port for a public client), and exchanges the code. Aliases `authorization_code`, `pkce`. Needs `--authorize-url` and `--client-id` |

### Endpoint and client

| Option | Default | What it does |
|---|---|---|
| `--token-url <url>` | **required** | The token endpoint |
| `--device-url <url>` | none | The device-authorization endpoint. Device grant only |
| `--client-id <id>` | none | The client identifier |
| `--client-secret <secret>` | none | The client secret |
| `--client-auth <how>` | `body` | How the client proves who it is. `body` — `client_id` and `client_secret` form-encoded in the body; `basic` — an HTTP Basic header (servers differ, and some accept only one), with special characters percent-encoded as RFC 6749 asks; `basic-raw` — the same without the encoding, for a server that expects them as they are. **With the certificate instead of a secret:** `private_key_jwt` (alias `jwt`) — an RFC 7523 client assertion, a short-lived JWT signed by `--cert`'s private key or `--pkcs11-module` (RS256 for RSA, ES256/384/512 for EC) whose header names the certificate by `x5t` and `x5t#S256`: Microsoft Entra ID's "certificate credentials", and the same at Okta, Ping and Keycloak; `tls_client_auth` (aliases `self_signed_tls_client_auth`, `mtls`) — RFC 8705: the mutual-TLS handshake itself authenticates the client and only `client_id` is sent. Both need a certificate (or `--pkcs11-module` for `private_key_jwt`) and `--client-id`, and refuse `--client-secret` |
| `--assertion-aud <aud>` | the token URL | The `aud` claim of a `private_key_jwt` assertion, for the server that wants its issuer URL rather than its token endpoint |
| `--authorize-url <url>` | none | The authorization endpoint. Code grant only |
| `--redirect-port <n>` | any free port | The loopback port the code grant listens on, for a provider that needs the exact redirect URI registered |
| `--no-browser` | off | Print the sign-in URL instead of opening the browser (for a remote session: open it on the machine you are at, which must reach the loopback redirect) |
| `--scope "<a b c>"` | none | Space-separated scopes |
| `--username <u>` | none | For the password grant |
| `--password <p>` | none | For the password grant |
| `--refresh-token <t>` | none | For the refresh grant |
| `--param k=v` | none | An extra form parameter — `audience`, `resource`, anything the server wants. Repeatable |
| `--pkcs11-module <path>` | none | Sign `private_key_jwt` assertions directly via PKCS#11 Cryptoki `C_Sign` (YubiKey PIV, OpenSC, SoftHSM2 — private key stays on token) |
| `--pkcs11-slot <id>` | first token | PKCS#11 token slot ID (requires `--pkcs11-module`) |
| `--pkcs11-label <label>` | first key | PKCS#11 `CKA_LABEL`, ID hex, or thumbprint selector (requires `--pkcs11-module`) |

### Reuse

| Option | Default | What it does |
|---|---|---|
| `--save` | off | Store the access token for reuse by later sends |
| `--for <api-url>` | none | The API origin the saved token applies to. **Required with `--save`**, and repeatable, because a token is scoped to what it is for — storing one without saying where it belongs would attach it to hosts it was never meant for. Anything but an `http(s)` URL is refused before a token is asked for |
| `--workspace <file>` | live state | Save into a workspace file instead of your live workspace |

### Output

| Option | Default | What it does |
|---|---|---|
| `--json` | off | Print the full result: access token, refresh token, expiry, granted scope |
| `-q, --quiet` | off | No notes on stderr |

With `tls_client_auth` the server may issue a **certificate-bound token** (RFC 8705): one that is
only accepted over a connection presenting the same certificate. When the access token is a JWT
with a `cnf.x5t#S256` claim, `token` says whether it is bound to the certificate you used, so a
"401 with a valid token" from the API is explained before you go looking.

Saved tokens are encrypted at rest for your Windows user — see
[Authentication](08-Authentication.md).

---

## run

```
certapi run <Collection[/Folder][/Request]> [options]
certapi run --all [options]
certapi run --chain <name> [options]
certapi run <file.har> [--cert … | --cert-file …] [options]
```

Runs saved requests as a **pass/fail suite**. A request passes when its assertions all pass, or —
if it has none — on any 2xx. **Exit 1 if any request fails**, which is what makes this usable in a
build.

Accepts the [transport](#transport-options) and [variable](#variable-options) blocks, and the
[certificate options](#certificate-options) without `--insecure`. The certificate options apply
only to a `<file.har>` or `--diff-har` replay: a saved request presents its own certificate, so a
`--cert` given for a collection, `--all` or chain run is ignored.

### What to run

| Option | Default | What it does |
|---|---|---|
| *(positional)* | — | A collection, folder, or single request by path: `"Orders"`, `"Orders/Get orders"`. Or a `<file.har>`: replays the captured archive's entries in order with the certificate you name; an entry has no assertions, so any 2xx passes, and so does the redirect (3xx) it recorded; one whose request body the archive does not hold is not sent, and fails; nothing is saved |
| `--all` | off | Run every saved request in the workspace |
| `--chain <name>` | none | Run a saved chain: its requests, in the order the chain names them, as one unit — so a token captured by one step is available to the next through its `{{variable}}`. Steps report PASS/FAIL; a failing step stops the chain unless it is marked to carry on, and the steps that never ran are reported as **SKIP** rather than dropped. Captures write into the environment the chain names, created on first use; an explicit `--env` beats it |
| `--data <file>` | none | A CSV or JSON dataset: run the request once per row, with each row's columns available as `{{variables}}`. See [Data-Driven Runs](13-Data-Driven-Runs.md) |
| `--diff-har <file.har>` | none | Replay a captured session and compare each response against the one it recorded, which turns a capture into a regression test. An entry passes only when its diff is identical — the status is part of the diff — and any difference exits 1. There is deliberately no `--diff-fail` here, because diffing the capture *is* the flag |

A replay does not follow a redirect the archive recorded: the request it led to is an entry of its
own, and following would send it twice. `-L` follows anyway. An archive that lists a redirect without
its headers is compared by its status there.

Entries that are not `http(s)`, such as a WebSocket or a `data:` address, are left out, and a warning
counts them.

A replay (a `<file.har>` positional or `--diff-har`) sends the archive's own requests as recorded,
so it refuses `--har`, `--junit`, `--md`, `--md-vault`, `--cookies`, `--cookie-jar`, `--data`, `--env`,
`--var`, `--strict-vars`, `--no-auto-token`, `--record`, `--no-record` and `--origin` (exit 2).

### Behaviour

| Option | Default | What it does |
|---|---|---|
| `--record` / `--no-record` | on for live state | Write each request's result back as its known-good state. On by default against the live workspace, off against a `--workspace` file — a file someone handed you is not yours to modify. A folder workspace has no place for responses, and `--record` says so there; elsewhere, results `--record` could not save exit 1 |
| `--cookies` | off | Keep one cookie jar for the whole run, so a login's `Set-Cookie` carries to later requests |
| `--cookie-jar <file>` | none | Like `--cookies`, with the jar loaded from and saved to this file, so a run's login carries to the next run or to `certapi send --cookie-jar` |
| `--no-auto-token` | off | Do not attach captured session tokens **or** captured session cookies |
| `--fail-fast` | off | Stop the suite on the first failing request and mark remaining requests as SKIP |
| `--parallel <n>` | `1` | Run independent requests concurrently with up to *n* workers (not with `--chain` or `--cookies`) |
| `--filter <glob>` | none | Keep only saved requests whose path matches this case-insensitive glob (`*`, `?`) |
| `--repeat <n>` | `1` | Repeat the suite *n* times |
| `--origin <origin>` | none | Check the suite's CORS too: every request is sent with `Origin: <origin>` and gets a `cors <origin> allowed` check alongside its own assertions, so the table, `--junit` and `--md` say which endpoints a page on that origin could read. The checks exist for the run only; nothing is written to the collection |
| `--cors-credentials` | off | With `--origin`, require that the page could read each answer **with credentials** — what a mutual-TLS API needs, since a browser presents the client certificate only on a credentialed request |
| `--cors-preflight` | off | With `--origin`, also send and verify the browser `OPTIONS` preflight for every non-simple request in the suite or chain |
| `--diff-ignore <path>` | none | A JSON path to ignore when diffing. Repeatable |
| `--diff-ignore-header <name>` | none | One more header to ignore when diffing. Repeatable |

### Output

| Option | Default | What it does |
|---|---|---|
| `--json` | off | A JSON envelope of results instead of the table. Each `url` is the address that was sent, with its credentials redacted; the `actual` of a failed assertion is the value that arrived, credential or not |
| `--har <file>` | none | Capture the whole suite — every request and every redirect hop — as one HTTP Archive. It is written last: when it cannot be, the results and the other reports are there, and the run exits 1 |
| `--har-include-secrets` | off | Keep the credentials in that archive (the same ones [`send --har`](#capturing-the-exchange) redacts) |
| `--junit <file>` | none | Also write the results as JUnit XML for a CI test report (Azure DevOps, GitLab, Jenkins, GitHub test reporters): one `<testcase>` per request, named by its label and classed by its folder; failed assertions are `<failure>`s with what arrived instead, a request that never got an answer is an `<error>`, and skipped chain steps are `<skipped>`. URLs and credentials are redacted as in `--md` |
| `--md <file>` | none | Write the run as a markdown note: a pass/fail table with per-request timings, each failed assertion **and what arrived instead** (the value of a credential header or field is shown as redacted), and `total`/`passed`/`failed` in frontmatter so a vault can chart a suite's health over time. A chain's report is numbered in step order, shows skipped steps, and links each step back to its request note from [`export markdown`](#export). Captured variables are listed **by name only** — a captured value is usually the credential the next step authenticates with |
| `--md-vault <folder>` | none | File that report as `certapi/runs/<name>-<timestamp>.md` instead: a new note per run, so the history a trend needs is never overwritten. A second run in the same second gets `-2`, `-3`, … |
| `--md-include-secrets` | off | Keep credential-looking query values in the report |
| `--html-report <file>` | none | Write a self-contained offline Cyclorama Dawn HTML5 report with pass/fail cards, searchable rows, and redacted URLs and assertions |

A report that cannot be written warns without changing the exit code: a build must not turn green
or red because of a folder permission.

The [retry options](#retries) apply here too. A saved request keeps its own retry settings unless a
flag overrides them.

---

## fuzz

```
certapi fuzz <base-url> [-w <wordlist>] [options]
```

Probe a wordlist against a base URL to map an undocumented API. See
[Endpoint Discovery](14-Endpoint-Discovery.md).

Accepts the [certificate](#certificate-options), [transport](#transport-options) and
[variable](#variable-options) blocks.

### Wordlist

| Option | Default | What it does |
|---|---|---|
| `-w, --wordlist <file>` | built-in | Paths to probe, one per line: `PATH`, or `METHOD PATH`; a full `https://` URL on a line overrides the base URL (another server gets neither the client certificate nor headers that hold credentials, and no variables are filled in); blank lines and `#` comments are ignored. `-` reads from stdin, so it composes with any tool that produces a list (a second Ctrl+C then quits at once). Omit it entirely for the built-in starter list. Under `--safe-mode` a list that names a writing method is refused (exit 2), and the built-in list goes without its few |
| `-X, --methods <list>` | `GET` | Comma-separated methods to try against each path. `GET,POST,OPTIONS` finds endpoints that exist but reject a GET |

### Request

| Option | Default | What it does |
|---|---|---|
| `-H, --header "k: v"` | none | A header added to every probe. Repeatable |
| `--bearer <token>` | none | `Authorization: Bearer …` on every probe |
| `--timeout <seconds>` | `100` | Per-probe timeout |
| `--no-auto-token` | off | Do not attach or capture session tokens |

`{{variables}}` resolve in the base URL, the headers and the wordlist's paths. `{{env:NAME}}` does not
resolve in a wordlist: a downloaded list must not be able to send your environment variables.

### Discovery

| Option | Default | What it does |
|---|---|---|
| `--concurrency <n>` | `8` | Parallel probes, 1–50 |
| `--delay <ms>` | `0` | Pause between probes. Be polite to somebody else's server — and to any rate limiter between you and it |
| `--raw-engine` | off | Use the zero-allocation pooled raw `Socket`/`SslStream` HTTP/1.1 probe engine (highest scan speed; drains plain response bodies without buffering, keeps at most 32 MiB of a compressed one and decodes at most 256 MiB; skips response-body auto-token capture; cannot be combined with `--har`; falls back automatically when proxies, HTTP/2/3, or custom CA/revocation options are active) |
| `--match <codes>` | none | Show **only** these status codes: numbers with commas between them (`200,401`), or `2xx` for every one from 200 to 299 |
| `--hide <codes>` | none | Hide these status codes, overriding the default view |
| `--all` | off | Show every probe, including 404s and connection errors |

With none of `--all`, `--match` or `--hide`, the table hides 404s and connection errors, because a
wordlist run is mostly misses by design.

Probes never follow redirects: a 3xx is itself a discovery signal, so the redirect options have no
effect here.

### Output

| Option | Default | What it does |
|---|---|---|
| `--json` | off | A JSON `{ results, summary }` document instead of the table |
| `-o, --output <file>` | none | Write what was found out as a wordlist (`PATH`, or `METHOD PATH` for a method other than GET) — or the JSON report, with `--json`. Feeds the next run |
| `--save-collection <name>` | none | Save what was found as saved requests in a collection, ready to send. A path with an `{{env:NAME}}` from the wordlist is left out and named in a warning: a saved request would resolve it when it is run |
| `--workspace <file>` | live state | Use a workspace file instead of the live state |
| `-q, --quiet` | off | No progress counter on stderr |
| `--har <file>` | none | Capture every probe as one HTTP Archive |
| `--har-include-secrets` | off | Keep the credentials in it (the same ones [`send --har`](#capturing-the-exchange) redacts) |

Ctrl+C ends the scan early: what was found until then is shown and saved like the results of a whole
one, the JSON summary carries `cancelledOf` (how many probes there were to make), and the exit code is 1.
It is also 1 when no probe could connect, and when a file or a collection you asked for could not be saved.

---

## bench

```
certapi bench <url> [options]
certapi bench "<Collection/Saved request>" [options]
```

Measure an endpoint's latency under load. A bench **reports numbers rather than passing judgement**:
an endpoint that answers 503 every time has still been measured, so a high failure rate exits 0.
Exit 1 when nothing answered at all, and when Ctrl+C ended the run early: the numbers of what was sent are
printed, with a note that says how much that was.

Accepts the [certificate](#certificate-options), [transport](#transport-options) and
[variable](#variable-options) blocks.

### Load

| Option | Default | What it does |
|---|---|---|
| `-n, --count <n>` | `100` | Total requests to send |
| `-c, --concurrency <n>` | `10` | Parallel workers, never more than `--count` |
| `--duration <seconds>` | none | Run for a wall-clock period instead of a fixed count. `-n` is then unused, and the two cannot be combined |
| `--warmup <seconds>` | none | Send for this long first and **discard every result**, so the figures describe a warmed-up endpoint. Warm-up requests are extra — they do not come out of `--count` |
| `--bench-retries` | off | Let the [retry options](#retries) apply during the bench. They are forced off by default, because a retry hides the very failure rate a bench exists to measure |
| `--pool` | off | Also report the connections the run actually used: how many were opened and how many requests each served. Turns the pooling note below into a measurement — a server answering `Connection: close` makes every request pay a fresh handshake, and that dominates the latency being reported |
| `--rate <rps>` | unlimited | Pace requests to a constant arrival rate (requests per second) across workers |
| `--raw-engine` | off | Use the zero-allocation pooled raw `Socket`/`SslStream` HTTP/1.1 or multiplexed HTTP/2 (`--http2 --streams`) bench engine for maximum RPS (falls back automatically when HTTP/3, proxy, redirects, or dynamic auth are used) |
| `--streams <n>` | `1` | Concurrent HTTP/2 streams multiplexed per connection (never more than the server allows; enables `--raw-engine` and `--http2` unless `--http1.1`/`--http3` is set, and defaults `-c` to `1` when `-c` is omitted) |
| `--pipeline <n>` | `1` | HTTP/1.1 pipelined requests per write batch (`1`..`64`; enables `--raw-engine` for `GET`/`HEAD`/`OPTIONS`; cannot be combined with `--http2`, `--http3`, `--streams`, `--pool`, `--rate`, or `--bench-retries`) |
| `--threshold <expr>` | none | Fail (exit 1) when an SLO regresses (repeatable), e.g. `p99 < 250ms`, `p50 <= 50ms`, `error-rate <= 1%`, `rps >= 50` |
| `--max-error-rate <value>` | none | Shorthand for `--threshold "error-rate <= <value>"` (accepts `0.01` or `1%`) |

### Request

| Option | Default | What it does |
|---|---|---|
| `-X, --method <m>` | `GET` (`POST` with `-d`) | HTTP method |
| `-H, --header "k: v"` | none | Add a header. Repeatable |
| `-d, --data <body>` | none | Request body. `-d @file` reads it from a file, byte for byte when it is not text. Implies POST unless `-X` says otherwise |
| `--content-type <ct>` | `application/json` (`application/octet-stream` for a binary `-d @file`) | Body content type |
| `--bearer <token>` | none | `Authorization: Bearer …` |
| `--timeout <seconds>` | `100` | Per-request timeout |

On a saved request these **override or add to** what it already carries; everything else about it —
its own auth, headers, body and transport settings — is used as saved. A multipart saved request
cannot be benched.

### Output

| Option | Default | What it does |
|---|---|---|
| `--json` | off | A JSON envelope instead of the summary table |
| `--histogram` | off | Print an ASCII latency distribution histogram below the summary |
| `--html-report <file>` | none | Write a self-contained offline Cyclorama Dawn HTML5 latency and throughput report with an embedded SVG percentile chart |
| `--csv <file>` | none | Export every measured request sample (`index,elapsed_ms,status,error,ok`) to a CSV file |

The report gives requests sent / succeeded / failed, elapsed, requests per second, the min / p50 /
p90 / p99 / max latencies, and status and error counts. **Percentiles come from a fixed-memory
`HdrHistogram`** (152 KB regardless of sample count; per-sample latencies are retained only when
`--csv` is requested).

**Connections are pooled and reused**, so only the first request to an origin pays the TCP connect
and the TLS handshake; `--warmup` removes that cost from the figures, and `--pool` shows whether it
happened. Through a proxy the same holds: the CONNECT tunnel and its handshake are made once and
reused. The command prints this caveat under every summary and carries it in the `--json`
envelope, because a latency figure without it is misleading. When the server answered
`Connection: close`, the note says so instead — "the server answered 'Connection: close' on 8 of 8
responses, so every request opened a new connection (and TLS handshake)" — and `--json` gives the
count as `closedByServer`.

**A request the server drops is counted as failed.** `bench` (without
`--bench-retries`) and `diff-env` never send such a request again, so a server that loses connections
shows it. One that closes idle connections without having said
`Connection: close` can show a few failures for the same reason.

---

## sse

```
certapi sse <url> [options]
```

Stream Server-Sent Events, printing each as it arrives. See
[Live Streaming](15-Live-Streaming.md).

Accepts the [certificate](#certificate-options) and
[streaming transport](#transport-options-streaming-subset) blocks.

| Option | Default | What it does |
|---|---|---|
| `-H, --header "k: v"` | none | Add a header to the subscription. Repeatable |
| `--max-events <n>` | unlimited | Stop after *n* events. What makes this usable in a script instead of a terminal you have to interrupt |
| `--answer-timeout <s>` | `300` | How long the server may take to send its response headers; `0` for no limit. Some servers send them only with the first event. Between events there is no limit |
| `--json` | off | One JSON object per event as newline-delimited JSON: `{event, data, id, retry}` — pipes straight into `jq` |
| `-q, --quiet` | off | No connecting/ended notices on stderr |
| `--workspace <file>` | live state | Read trust pins and captured tokens from a workspace file |
| `--no-auto-token` | off | Do not attach a captured bearer token to the request |

Runs until the stream ends, `--max-events` is reached, or Ctrl+C. Exit 0 when the stream ends, even with fewer events than `--max-events`, 1 on a
transport error and when the answer is not an event stream (a login page, a JSON error).

---

## ws

```
certapi ws <url> [options]
```

Open a WebSocket, optionally send messages, and print what arrives. `ws://` or `wss://`.

Accepts the [certificate](#certificate-options) and
[streaming transport](#transport-options-streaming-subset) blocks — a `wss://` handshake can
present a client certificate like any other TLS connection.

| Option | Default | What it does |
|---|---|---|
| `-H, --header "k: v"` | none | Add a header to the handshake. Repeatable — this is where a subprotocol (`Sec-WebSocket-Protocol: name`, several separated by commas) or an auth header goes |
| `--origin <origin>` | none | Send `Origin: <origin>` on the handshake, as a page there would. CORS does not apply to WebSockets, so this is how a server that checks the origin itself is tested; a refusal (403) says so. [`cors <ws-url> --audit`](#cors) tries the risky origins |
| `-m, --message <text>` | none | Send this text after connecting. Repeatable, in order |
| `--expect <n>` | unlimited | Stop after receiving *n* messages. Makes a request/response exchange scriptable. `--expect 0` means send only: nothing is waited for |
| `-q, --quiet` | off | No connect/send/close notices on stderr |
| `--workspace <file>` | live state | Read trust pins and captured tokens from a workspace file |
| `--no-auto-token` | off | Do not attach a captured bearer token to the handshake |

Lines piped on stdin are sent as text messages after the `-m` values, each as it arrives — so a
stdin that is a pipe nobody closes (a CI step, a scheduled task) does not hold the connection
back, and `-m … --expect 1` there still finishes. The rest of the lines are sent before the command
ends; an input still arriving two seconds after `--expect` is met is left, with a warning. With
`--expect 0`, everything piped is sent before the command ends. At a terminal, each line you type is sent as it is entered. Received text messages print to stdout as they arrive, and a binary
frame prints as `[binary N bytes]`. Runs until the server closes, `--expect` is reached, or Ctrl+C.
Exit 0 on a clean close; exit 1 when the connection fails or breaks, when the server closes it with an
error code (1008, 1011, …), and when it closes before the messages `--expect` waits for have arrived,
or with `--expect 0` before all of the input was sent.

---

## certs

```
certapi certs [options]
```

List the client certificates available to you.

| Option | Default | What it does |
|---|---|---|
| `--filter <text>` | none | Show only certificates whose subject, issuer or thumbprint contains this text |
| `--store <location>` | `CurrentUser` | `LocalMachine` searches both the machine store and your own |
| `--valid-only` | off | Hide already-expired certificates |
| `--client-auth-only` | off | Show only certificates carrying the Client Authentication EKU |
| `--expiring-within <days>` | none | Show only certificates already expired or expiring within `<days>` days. With `--inspect` or `--inspect-file`, say whether that one is |
| `--fail` | off | With `--expiring-within`, exit 1 when any matching certificate is found, or when the one given to `--inspect` or `--inspect-file` expires by then |
| `--inspect <thumb\|subject>` | none | Show full X.509 details (SANs, EKUs, key algorithm/size, CNG/hardware provider, chain status) for one store certificate |
| `--inspect-file <path>` | none | Show full X.509 details for a `.pfx`/`.p12`/`.pem`/`.crt`/`.cer` file on disk. Its chain can use the other certificates in the file, but does not trust a root because it is in there |
| `--cert-password <pw>` | none | Password for an encrypted `.pfx`/`.p12` file or PEM key with `--inspect-file` |
| `--key-file <path>` | none | Separate private key file for a PEM file with `--inspect-file` |
| `--check-revocation` | off | With `--inspect` or `--inspect-file`, perform online OCSP/CRL revocation checking |
| `--providers` | off | Probe and list available OS and hardware PKI providers (Windows Store, PKCS#11, macOS Keychain, TPM 2.0) |
| `--pkcs11-module <path>` | none | Probe an explicit local PKCS#11 module path with `--providers` |
| `--health` | off | Run the Fleet Certificate Health Radar on local store certificates and any `--target` remote TLS endpoints |
| `--target <url\|@file>` | none | Remote TLS endpoint URL or `@file` list of URLs to probe under `--health` (repeatable) |
| `--warn-days <n>` | `30` | Warning expiry window in days for `--health` |
| `--fail-days <n>` | `14` | Failure expiry window in days for `--health` (exits `1` on violation) |
| `--concurrency <n>` | `8` | Maximum parallel TLS endpoint probes for `--health` (`1`..`64`) |
| `--ca-file <pem>` | none | Extra trusted root CA PEM/DER file for `--health` endpoint probes (repeatable) |
| `--insecure` | off | Ignore server trust chain errors for `--health` endpoint probes |
| `--workspace <file>` | live state | Workspace file supplying pinned `TrustedServerCerts` for `--health` |
| `--prometheus` | off | Emit Prometheus exposition metrics (`certapi_cert_expiry_days`, `certapi_cert_health_ok`) for `--health` |
| `--html-report <file>` | none | Write a self-contained offline Cyclorama Dawn HTML5 health report for `--health` |
| `--json` | off | Machine-readable output instead of the table |

Each row gives the subject, issuer, thumbprint and expiry, and flags whether the certificate is
marked for client authentication. Start here when `--cert` cannot find what you meant.

---

## inspect

```
certapi inspect [<value|file|->] [options]
```

Decodes enterprise authentication tokens and PKI artifacts completely offline with zero network calls: JWT/JWS, SAML 2.0 XML (raw, HTTP-POST Base64, and HTTP-Redirect URL+Deflate with a 2 MiB inflation cap and DTD-prohibited XML reader), ASN.1 DER/BER and PEM (X.509, CRL, OCSP, PKCS#7, CSR), SPNEGO and NTLM (redacting offline-crackable NTLMv2 challenge responses), and OIDC discovery JSON.

| Option | Default | What it does |
|---|---|---|
| `--type <kind>` | `auto` | Format to decode: `auto`, `jwt`, `saml`, `asn1`, `x509`, `crl`, `ocsp`, `spnego`, `ntlm`, or `oidc` |
| `--json` | off | Print machine-readable JSON output |

Pass `-` (or omit the positional when piping stdin) to decode from standard input. XML/SAML signatures are explicitly marked unverified in offline mode.

---

## selftest

```
certapi selftest [--json]
```

Prove the whole mutual-TLS path works on this machine, without needing a server. It generates a
certificate authority, a server certificate and a client certificate in memory, stands up a
loopback mutual-TLS server, and makes one authenticated round trip.

| Option | Default | What it does |
|---|---|---|
| `--json` | off | Machine-readable result instead of the summary |

**If this fails, the problem is local** — certificate loading, or the TLS stack — and not the API
you were trying to reach. That is the entire point: it separates "my machine cannot do mutual TLS"
from "that server will not accept me".

---

## mock

```
certapi mock [options]
```

A local test server to fire requests at. Runs until Ctrl+C. See [Mock Server](18-Mock-Server.md).

### Listening

| Option | Default | What it does |
|---|---|---|
| `--port <n>` | `8770` | Port to listen on. `0` picks a free one |
| `--http` | **default** | Plain HTTP — hit it with anything, no certificates involved |
| `--tls` | off | HTTPS with a generated server certificate for `localhost`, issued by the mock's own certificate authority (`mock-ca.cer`) |
| `--mtls` | off | HTTPS that **also requires** a client certificate. Any certificate is accepted; the point is to exercise the presenting side |
| `--cert-dir <dir>` | `./certapi-mock-certs` | Where generated certificates are written. They are kept and used again on the next start while they are good, so `mock-ca.cer` is trusted once; the private keys are kept encrypted to your Windows account ([details](18-Mock-Server.md#modes-and-certificates)) |
| `--new-certs` | off | Make new certificates, with a new `mock-ca.cer`, instead of the kept ones |
| `-q, --quiet` | off | Do not log each request |
| `--fast` | off | Zero-allocation pipelined benchmark fast-path on `GET /ok` and `GET /ping` (implies `--quiet`; other routes fall back to the built-in echo server; cannot be combined with `--routes`, `--har`, `--cors`, or `--no-keep-alive`) |
| `--no-keep-alive` | off | One request per connection: every response says `Connection: close`, as a server that does not keep connections would. By default a connection is kept for the next request whenever the response is framed by its length (not a stream, a WebSocket, a HEAD, a 204/304, or a route's deliberate fault), so a client or `bench` measures requests rather than handshakes |
| `--cors [<origins>]` | off | Behave like a server with a CORS policy: answer preflights itself (204, or 403 for an origin it does not allow) and put `Access-Control-*` headers on every response to a page — the exact origin, credentials allowed, every header exposed, `Vary: Origin`. With no value any origin is allowed; a comma-separated list (repeatable) allows only those, and any other origin gets **no** CORS headers, so a browser blocks it — a front end can be tested against both answers. Applies to declared routes and replays too. Without `--cors` the built-in routes answer `Access-Control-Allow-Origin: *`, as before |
| `--cors-headers <list>` | echo | The request headers a preflight is allowed, comma-separated (repeatable), instead of echoing what it asked for. Only with `--cors` |
| `--cors-methods <list>` | the one asked + common | The methods a preflight is allowed, instead of the one it asked about plus GET, HEAD, POST, PUT, PATCH, DELETE and OPTIONS. Only with `--cors` |
| `--cors-expose <list>` | every header | The response headers a script may read. Only with `--cors` |
| `--cors-max-age <n>` | `600` | `Access-Control-Max-Age` on a preflight, in seconds. Only with `--cors` |
| `--cors-star` | off | Answer `Access-Control-Allow-Origin: *` with no `Access-Control-Allow-Credentials` — right for public data, and exactly what a credentialed request (a client certificate, a cookie) fails against. Not with a list of origins |
| `--cors-fault <fault>` | none | Get CORS wrong on purpose, so a client's (or a checker's) handling of a broken server can be tested: `double-origin` (two `Access-Control-Allow-Origin` values), `preflight-401` (preflights answered 401), `preflight-redirect` (a 302 a browser will not follow), `preflight-only` (CORS headers on the preflight, none on the response), `no-vary` (the origin echoed without `Vary: Origin`), `star-with-credentials` (`*` with `Access-Control-Allow-Credentials: true`), `null-origin`, `missing-expose`, `bad-methods`, `bad-headers`, `preflight-no-pna`, or `preflight-require-cert` (403 on `OPTIONS` without a client certificate) |

A [`--routes`](18-Mock-Server.md#declaring-your-own-routes) route can carry its own `"cors"`:
`false` (no CORS at all for that route), `true` (any origin), or an object with `origins`, `headers`,
`methods`, `expose`, `maxAge`, `star` and `fault`, as the flags above. It replaces `--cors` for
requests to that route, and works without `--cors`; a preflight is matched to the route its real
request would reach, by the method it asks about.

With `--tls` or `--mtls`, the server certificate — and for `--mtls` a ready-to-use client `.pfx` —
are written to the certificate directory, so you can trust one and present the other.

### Misbehaving on purpose

| Option | Default | What it does |
|---|---|---|
| `--tls-mode <mode>` | `valid` | Serve a deliberately **broken** server certificate so a client's own error paths can be exercised from a terminal: `valid`, `expired`, `wrong-host`, or `self-signed`. Needs `--tls` or `--mtls` |

This is how you test what your client does when a certificate goes bad — without waiting for one to
expire, or talking a colleague into breaking a staging server.

### Serving your own shapes

| Option | Default | What it does |
|---|---|---|
| `--routes <file>` | built-in | Serve the routes declared in a JSON scenario file instead of the built-in routes (a miss gets the scenario's fallback, or 404). Each route says what it **matches** (method, path glob or regular expression, required query and headers) and what it **answers** (status, headers, an inline body or a `bodyFile`). Matched top to bottom, first match winning |
| `--har <file>` | none | Replay a captured HTTP Archive instead: each request is answered with the recorded response for that method and path (query included when it disambiguates), in recorded order. A request that got no answer (status 0) is left out |
| `--no-match-status <code>` | `404` | The status for a request that matches nothing in the archive. Only with `--har` |

With both `--routes` and `--har`, a request the routes miss **falls through to the recording**, so a
scenario can override a few endpoints of a captured session and leave the rest as recorded.

A scenario file can also inject faults (delays, dropped connections, sequences of differing
responses) and require credentials, so an endpoint can be made to fail exactly the way the real one
does. The built-in echo routes are not served while replaying a HAR.

---

## import

```
certapi import <kind> <source> [--into <folder>] [--workspace <file>]
```

Bring requests in from somewhere else. See [Import & Export](17-Import-and-Export.md).

| Kind | Source | Notes |
|---|---|---|
| `curl` | a quoted cURL command | Understands `-X`, `-H`, `-d` (also `@file`), `-u` (also with `--digest` and `--ntlm`), `-k`, `-G`, `--url-query`, `--json`, `-I`, `-F`, `-T`, clusters such as `-XPUT`, bearer headers, quoting (including bash `$'…'`) and line continuations, and Chrome's "Copy as cURL (cmd)" `^"` format. Options that say what to do with the answer (`-o`, `-m`, …) are skipped; one that changes the request and has no place in a saved one (`--cert`, `--proxy`, `--resolve`, …) is named in a warning |
| `openapi` | a `.json` document (YAML is refused with a message: convert it to JSON first) | One saved request per operation, organised by tag. A path parameter `{id}` becomes the variable `{{id}}`; other parameters, request bodies and credentials are left out and named in a warning. A path given as a `$ref` inside the document is followed; one that leads out of it, and an operation whose method certapi does not know, is named in a warning too |
| `har` | a `.har` archive | A captured session becomes saved requests. A binary body, which a saved request cannot hold, is named in a warning, and entries that are not `http(s)` are left out with one |
| `postman` | a Collection v2.0/v2.1 export | Folders, both URL forms, path variables, query rows, headers (disabled stays disabled), raw/urlencoded/formdata bodies, bearer/basic/apikey auth with request-level beating folder and collection level, and collection variables as an environment (Postman's "secret" type stays secret here) |
| `insomnia` | a v4 export | Folders rebuilt from the flat resource list, disabled rows preserved, path parameters, text and form bodies, bearer and basic auth, environments with what they inherit, and what a folder sets for its requests. `{{ _.name }}` is translated to `{{name}}` |
| `wsdl` | a WSDL 1.1 document (or the SOAP 1.2 binding variant) | One POST per operation at the port's address, with the right content type, `SOAPAction`, and an envelope skeleton |
| `http` | a VS Code / JetBrains `.http` or `.rest` file | `###` request separators, `@var = value` file variables, query continuations, headers, bearer, basic and digest auth, and bodies, also from a file (`< ./body.json`) |
| `bruno` | a Bruno `.bru` file or collection directory | Imports requests, folders, headers, variables, query and path parameters, bodies, auth, and assertions; what the collection and its folders set is written into the requests |

| Option | Default | What it does |
|---|---|---|
| `--into <folder>` | root | Put the imported requests in this collection folder |
| `--workspace <file>` | live state | Import into a workspace file instead of your live workspace |

**Anything unsupported is a named warning, never a silent drop.** A `{% tag %}` template in an
Insomnia export has no equivalent here and is left in place with a warning; WSDL types are not
expanded, so each part is a commented placeholder and imported schemas are named rather than
fetched; Postman, Insomnia, Bruno and `.http` scripts are JavaScript and are not run. You are told what did not come across.

---

## export

```
certapi export openapi [<folder>] -o <file> [--workspace <file>]
certapi export openapi --from-har <file.har> -o <file> [--host <h>] [--no-template-ids]
certapi export workspace -o <file> [--workspace <file>] [--include-secrets]
certapi export markdown -o <folder> [--workspace <file>] [--into <name>] [--index] [--include-secrets]
certapi export code <curl|powershell|python|csharp> <Collection/Request> [-o <file>] [--env <name>] [--workspace <file>]
certapi export sdk <csharp|typescript|python> (--from-openapi <file> | --from-har <file> | --from-cassette <file>) [--host <h>] [-o <file>]
certapi export proto (--from-har <file> | --from-cassette <file> | --from-bin <file>) [--package <pkg>] [--message <name>] [--host <h>] [-o <file.proto>]
```

| Option | Applies to | Default | What it does |
|---|---|---|---|
| `-o, --output <path>` | all | required (optional for `code`, `sdk`, `proto`, defaults to stdout) | The file to write — or, for `markdown`, the folder |
| `--workspace <file>` | `openapi`, `workspace`, `markdown`, `code` | live state | Read from a workspace file instead of the live state |
| `--env <name>` | `code` | none | Resolve `{{variables}}` from this environment when generating the snippet |
| `--from-har <file>` | `openapi`, `sdk`, `proto` | none | Build the document, SDK, or inferred `.proto` from a captured HAR archive |
| `--from-openapi <file>` | `sdk` | none | OpenAPI 3.x or Swagger 2.0 JSON specification file |
| `--from-cassette <file>` | `sdk`, `proto` | none | `.certsnap` session cassette file (redacted by default) |
| `--from-bin <file>` | `proto` | none | Raw binary protobuf or gRPC wire frame file |
| `--package <pkg>` | `proto` | `inferred.v1` | Package name for the inferred `proto3` file |
| `--message <name>` | `proto` | `InferredMessage` | Root message name for the inferred `proto3` file |
| `--host <h>` | `openapi`/`sdk`/`proto` `--from-har` | all hosts | Keep only entries for this host, case-insensitive |
| `--no-template-ids` | `openapi --from-har` | off | Keep identifier-looking path segments literal instead of turning them into `{id}` |
| `--include-secrets` | `workspace`, `markdown` | off | Keep secrets instead of stripping them |
| `--into <name>` | `markdown` | `certapi` | The subfolder inside the output folder to write into |
| `--index` | `markdown` | off | Also write `index.md`, a table of every request |

### openapi

Writes collections — optionally one root folder — as an OpenAPI 3.0 document. **Auth is exported as
a security scheme description only, never the secrets.** An operation on another host than the
document's gets a `servers` entry of its own, a `{{variable}}` in a path becomes a declared path
parameter, and a request the document has no place for (a second one with the same method and path, or a
method OpenAPI does not know) is named in a warning. A request's name becomes the `summary`, without a
key that stands in it.

### code

Writes a snippet that sends what `run` sends: address, headers, body or form parts with their files,
sign-in **with its password**, client certificate, proxy, redirects, HTTP version and timeout. What a language
cannot do is named in a warning and in a comment in the snippet. A PowerShell file starts with a byte
order mark, which Windows PowerShell 5.1 needs. See
[Copy the request as code](07-Building-Requests.md#copy-the-request-as-code).

### workspace

Writes the whole workspace as a portable JSON file, with window geometry stripped. Secrets —
captured tokens and cookies, saved auth values, saved proxy passwords, secret environment variables,
history response bodies and credential response headers, known-good snapshots, and credentials
typed into requests (secret header and query values, password and secret fields in JSON, XML, form and
multipart bodies, `user:password@` in addresses) — are **stripped by default**, since an exported
workspace is a file people email to each other. A value that only refers to a variable is kept;
see [Import and Export](17-Import-and-Export.md) for the details. `--include-secrets` keeps them: auth values, secret
variables, tokens and stored responses are encrypted for the current Windows user, but credentials typed
into headers, addresses, parameters and bodies are **plain text**. The command reports on stderr what
was stripped, or how many credentials are in the file as plain text.

### markdown

Writes the workspace as a folder of linked markdown notes: one per saved request, plus environments
and chains, with YAML frontmatter and `[[wikilinks]]`. **An Obsidian vault is just a folder of
markdown files**, so `-o` can point straight at one — and the same output works in Logseq, Foam, a
documentation repository or a plain wiki.

Re-exporting **overwrites the same notes in place**, so a generated note you edited by hand is
overwritten too; that is why the tree lives in its own subfolder, and why `--into` exists if
`certapi` clashes with something in your vault.

Credential values — including ones hiding in a URL query string — are redacted by default, because
**vaults sync**. The header *name* is kept, since "this request sends a bearer token" is what a
catalogue should record.

---

## workspace

```
certapi workspace init <dir> [--force] [--json]
certapi workspace export-dir <dir> [--workspace <file|dir>] [--strip-secrets] [--force] [--json]
certapi workspace import-dir <dir> [--workspace <file|dir>] [--replace] [--trust-pins] [--json]
certapi workspace status <dir> [--json]
```

Manage Git-native plain-text folder workspaces (`certapi-workspace.json`, `collections/**/*.http`, `chains/*.chain.json`, `environments/*.env`, and gitignored DPAPI-encrypted `.env.local`). Tracked files never contain plaintext secrets, `KnownGood` response snapshots, or captured session tokens/cookies, and any command taking `--workspace <path>` accepts either a `.json` file or an initialized folder workspace transparently.

| Option | Applies to | Default | What it does |
|---|---|---|---|
| `--workspace <path>` | `export-dir`, `import-dir` | live state | Source workspace for `export-dir` or target workspace for `import-dir` |
| `--strip-secrets` | `export-dir` | off | Omit `.env.local` and write only redacted/placeholder tracked files (required when per-user encryption is unavailable and secrets exist) |
| `--replace` | `import-dir` | off | Replace target collections, chains, and environments instead of [merging](32-Git-Workspaces-and-Cassettes.md#exporting-and-importing) |
| `--trust-pins` | `import-dir` | off | Also trust the server certificates the folder [pins](#trust). Without it, the ones your workspace does not pin are named and left out |
| `--force` | `init`, `export-dir` | off | `init`: overwrite an existing `certapi-workspace.json`. `export-dir`: write over another workspace, delete files added by hand, or with `--strip-secrets` delete an `.env.local`; without it, such an export is refused (exit `3`) |
| `--json` | all | off | Print machine-readable JSON output |

In `--safe-mode`, read-only `status` is permitted while `init`, `export-dir`, and `import-dir` are refused (exit `2`).

---

## trust

```
certapi trust list   [--workspace <file>] [--json]
certapi trust add    <host> (--thumbprint <t> | --ca <t> | --spki <b64> | --from-url <https-url> [--ca | --spki]) [--workspace <file>]
certapi trust remove <host> [--thumbprint <t> | --ca <t> | --spki <b64>] [--workspace <file>]
```

Pinned server-certificate thumbprints, per host. **A pinned host is reachable without
`--insecure`** — which is the point: pinning one endpoint is a far smaller hole than turning
verification off everywhere.

| Option | Applies to | Default | What it does |
|---|---|---|---|
| `--thumbprint <t>` | `add` | — | Pin this exact SHA-1 thumbprint for the host. Colons, spaces and lower case are fine; it is stored as the 40 upper-case hex digits a certificate reports. Anything that is not a SHA-1 thumbprint (a SHA-256 fingerprint, say) is refused rather than stored as a pin that can never match |
| `--ca <thumbprint>` | `add` | — | Pin the **issuer** instead of the leaf: any certificate for the host that chains to this CA is accepted. The certificate must still name the host, must be valid now and meant for servers, and every link up to the CA must be validly signed. Survives the routine renewal that keeps the issuer. With `--from-url` and no value, the issuer the server presented is pinned |
| `--spki <b64>` | `add` | — | Pin the **public key** instead of the leaf: base64 of the SHA-256 of its SubjectPublicKeyInfo (44 characters; hex is refused). Survives a renewal that keeps the key. With `--from-url` and no value, the key the server presented is pinned |
| `--from-url <https-url>` | `add` | — | Connect once, capture what the server actually presented, and pin its thumbprint — so you do not transcribe forty hex characters by hand. The URL's host must be the host being pinned. Takes the [streaming transport subset](#transport-options-streaming-subset); through a proxy the TLS session is tunnelled and the certificate cannot be observed, which the command says plainly |
| `--thumbprint <t>`, `--ca <t>`, `--spki <b64>` | `remove` | all | Remove only this pin, of the kind the option names. With none of them, every pin for the host is removed |
| `--workspace <file>` | all | live state | Read and write a workspace file instead of the live state |
| `--json` | `list` | off | Machine-readable output |

`add` takes exactly one pin: a thumbprint, `--ca <t>`, `--spki <b64>`, or `--from-url` (optionally
with a bare `--ca` or `--spki`). `--thumbprint` or `--from-url` together with `--ca <t>` or
`--spki <b64>` is refused, `--ca` with `--spki` is refused, and a bare `--ca` or `--spki` without
`--from-url` is refused (exit 2).

Also accepts the [certificate options](#certificate-options) except `--insecure`, because
`--from-url` may need a client certificate to complete the handshake it is inspecting. `--insecure`
is not needed: `--from-url` always completes the handshake to observe the certificate, and what it
observed is only stored as the pin you asked for.

`<host>` is a bare host name. A URL, a port or a path typed there is reduced to the host with a
note, because that is what pins are looked up by.

**A pin never overrides revocation.** A certificate the issuer has revoked is refused even past a
pin — pinning says "I know this certificate", not "ignore its issuer".

---

## serve

```
certapi serve <upstream> --port <n> [options]
certapi serve --port <n> --upstream <name>=<url> [--upstream …] [options]
certapi serve --port <n> --allow <hosts> [options]
certapi serve --profile <name>
```

A local gateway that forwards to one site or many **and presents your client certificate on the
way**. The answer for a browser, a tool, or a library that cannot do mutual TLS itself: point it at
`http://127.0.0.1:<port>` and the gateway handles the certificate. See
[Local Gateway](19-Local-Gateway.md), which also covers the `--routes` file format and the profile
`serve` section.

At start it prints a table — each site, the URL to open, its upstream, the certificate it presents
and what it does differently — and one `every site:` line for the gateway-wide settings. `--check`
prints the same table and exits without starting.

Answers **loopback callers only** unless `--listen` is given, because a gateway that presents your
certificate must not be reachable by anything but you without a token.

Accepts the [certificate](#certificate-options) and [transport](#transport-options) blocks.

### Listening and routing

| Option | Default | What it does |
|---|---|---|
| *(positional)* | — | The site at `/`: an upstream URL, or a saved website name from the workspace. A URL with `user:password@` in it is refused, here, in `--upstream`, and in `--shadow` |
| `--upstream <name>=<url>` | none | A site called `name`, mounted at `/name` (and at `name.gw.localhost` with `--vhost`). `/path=<url>` mounts at a path instead; longest prefix wins. Repeatable |
| `--port <n>` | **required** | Local port to listen on (or `port` in the profile's `serve` section) |
| `--check` | off | Resolve and validate every site, certificate, file and flag, print the table of sites to stdout, and exit 0 — or 2/3 when the configuration is not usable. Nothing is bound, installed or contacted, so the port bind, the URL reservation for `--vhost`/`--listen` and the `--tls` binding are only tried at a real start |
| `--allow <hosts>` | off | **One gateway, many sites.** A request to `/_/https://host[:port]/path` is forwarded to that host with the client certificate, for any host on this comma-separated list: exact names, `*.suffix` wildcards, or `*` for every host (an open relay on loopback, logged as such). Anything else is `403` before a socket is opened. Static `--upstream` mounts work beside it; Location and cookie rewriting follow the `/_/https://host` prefix the same way they follow a mount. `/_/` and `/_certapi/` are reserved |
| `--timeout <seconds>` | `100` | How long to wait for the upstream's **response headers**. A body that streams for longer — events, long polls, downloads — is not cut off; a slow upstream is `504` |
| `--max-body <bytes>` | none; `64m` with `--h2-listener` | Refuse a request body larger than this with `413`. `k`/`m`/`g` suffixes. `--h2-listener` holds each request body in memory until it is whole, hence its limit |
| `--max-connections <n>` | `16` | Connections the gateway may open to one site at once for requests (each WebSocket has one of its own). A request past it waits for one to come free, within `--timeout`. Profile key `maxConnections` ([limits](19-Local-Gateway.md#limits-and-health)) |
| `--connection-lifetime <seconds>` | `600` | How long one connection to a site is used before a new one replaces it; `0` keeps a connection while it is in use. A request on it is never cut off. Without a limit, a site that moved (a DNS failover, a load balancer's new members) is not followed until a restart. Profile key `connectionLifetime` ([limits](19-Local-Gateway.md#limits-and-health)) |
| `--retry <n>` | `0` | Send a request to the upstream again when the connection fails or the answer is a `--retry-on` status, with `send`'s backoff and `Retry-After` honoured. Every attempt and wait shares `--timeout`; `GET`/`HEAD`/`OPTIONS`/`PUT`/`DELETE` only unless `--retry-unsafe`; a body up to 1 MB goes again whole, a larger one only if the connection failed before it was sent. The request line says `(3 attempts)`. Profile key `retry` in the `serve` section ([retries](19-Local-Gateway.md#retries)) |
| `--http2` | off | Offer HTTP/2 to https sites: many requests share one connection and one certificate handshake; a site without it answers in HTTP/1.1. Not for plain http sites (`--http2-prior-knowledge` is) or Windows sign-in sites ([HTTP/2](19-Local-Gateway.md#http2)) |
| `--max-requests <n>` | `256` | Requests the gateway handles at once, WebSockets included; one more is answered `503` with `Retry-After: 1`. `/_certapi/` and CORS preflights do not count and are always answered. Profile key `maxRequests` |
| `--forwarded` | off | Add `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host` and `Via: 1.1 certapi` to forwarded requests, for an upstream that builds links from them |
| `--routes <file>` | none | Sites from a JSON file, repeatable: `[{ "name": "hr", "upstream": "https://hr.corp:8443", "cert": "CN=svc-hr", "windowsAuth": true }, …]` or `{ "routes": […] }` (or `"sites"`). Each site can set `cert` (or `certFile`/`certPassword`/`keyFile`), `insecure`, `caFile`, `revocation`, `windowsAuth`/`windowsUser`/`windowsPassword`, `headers` and `sni`, each overriding the gateway's flag for that site only; `prefix` mounts at a path instead of `/name`. Paths are relative to the file; values may be `${env:NAME}`. A missing certificate or file is a startup error naming the site. Full field list in [Local Gateway](19-Local-Gateway.md#sites-with-their-own-certificate-and-settings---routes) |
| `--vhost [<suffix>]` | off | **One origin per site** instead of one path each. Site `api` answers at `http://api.gw.localhost:<port>/`, the site at `/` at `http://gw.localhost:<port>/`, and an allowed dynamic host at `http://<host>.gw.localhost:<port>/` (`hr.corp--8443` for a port, `http--pub.corp` for plain http). Paths, cookies and origins reach the browser as the upstream wrote them; a cross-site redirect lands on the other host. Browsers resolve `*.localhost` to loopback by themselves; another suffix needs a hosts-file entry. Binds every interface (Windows needs a one-time URL reservation; the `netsh` command is printed) but answers **only loopback callers** unless `--listen` is also given. `127.0.0.1` keeps working in path form beside it. With `--tls` the gateway certificate also names the suffix, every site under it, and each `--allow` host on its default https port; an allowed host on another port or over http (or under `--allow *`) warns once in the browser |
| `--listen <address>` | loopback | Also answer on this address — an IP address, `0.0.0.0`, `::`, `+`, `*` or `localhost` — so a VM, a container or a teammate can use the gateway. A loopback address (`127.0.0.1`, `::1`, `localhost`) needs no token and stays loopback-only, even under `--vhost`. Any other address **requires `--token`**, because anything that reaches the port then reaches your client certificate. With `--tls` only `127.0.0.1` or `::1` is accepted. On Windows a non-loopback prefix needs a one-time URL reservation; the exact `netsh http add urlacl` command is printed when it is missing |
| `--workspace <file>` | live state | Resolve a saved-website upstream from a workspace file |
| `--open [<path>]` | off | Once the gateway is listening, open the default browser at the first site (its `--vhost` host, or its mount), or at this path on the gateway |
| `-q, --quiet` | off | No startup table, per-request log or notes; warnings and the once-a-minute health line still print |
| `--shadow <url>` | none | Asynchronously mirror live traffic to a canary/shadow base URL on both `HttpListener` and `--h2-listener` and diff status, headers, and JSON bodies via `ResponseDiff`. The shadow is connected to directly, never through a proxy, and gets each request once. `--resolve`, `--connect-to` (a rule that names the shadow's host), `--interface`, `-4`/`-6`, `--tls-min`, `--connect-timeout`, `--offline`, `--revocation`, `--revocation-strict` and the certificates pinned with [`trust`](#trust) hold for it as well; the other transport options are for the sites alone |
| `--shadow-rate <0..1>` | `1.0` | Fraction of requests to shadow (`0.0`–`1.0`; requires `--shadow`) |
| `--shadow-cert <sel>` | gateway `--cert` | Client certificate (store selector or `.pfx`/`.pem` path) for the shadow upstream |
| `--shadow-cert-password <pw>` | none | Password for an encrypted `--shadow-cert` `.pfx`/`.p12` file |
| `--shadow-key-file <path>` | none | Private-key file for a split `--shadow-cert` PEM certificate |
| `--shadow-ca-file <path>` | none | Extra root CA file(s) for shadow upstream validation (repeatable) |
| `--shadow-insecure` | off | Ignore server certificate errors on the shadow upstream |
| `--shadow-timeout <sec>` | `10` | Per-request timeout for shadowed calls |
| `--shadow-max-body <n>` | `1048576` | Maximum request/response body bytes to tee for shadowing (larger bodies and SSE streams are skipped) |
| `--shadow-ignore <path>` | none | JSON path to ignore when diffing shadow responses (repeatable) |
| `--shadow-diff <file>` | none | Write JSON shadow diff report to this file on shutdown. It holds 5000 exchanges; past that, identical ones are left out before drifted ones, and `diffsLeftOut` and `driftsLeftOut` in the report and the closing summary say how many. A missing folder is made, and a file that cannot be written is refused at the start and by `--check` (exit 3); if it cannot be written at the end, the exit code is 1 |
| `--shadow-export-suite <file>` | none | Export shadowed exchanges as a runnable `AppState` workspace JSON suite on shutdown: the first 500, and the closing summary says how many were left out. Checked at the start as `--shadow-diff` is |

While it runs, the gateway looks for a renewal of each client certificate every 5 minutes and
presents one it finds without a restart, and warns daily within 14 days of a certificate's expiry
(hourly once expired); see [certificates while the gateway runs](19-Local-Gateway.md#certificates-while-the-gateway-runs).
When several certificates match `--cert` and all are one subject from one issuer (a renewal beside
the certificate it replaces), every command uses the newest and says which.

The gateway answers two paths itself, never forwarding them: `/_certapi/health` (state as JSON,
including each presented certificate's `notAfter` and `daysLeft`) and `/_certapi/routes` (each site's name, prefix, upstream, certificate and settings; the allow
list). Both honour `--token`, and both answer with `--h2-listener` as well.

**From a profile.** A profile's `serve` section has `port`, `vhost`, `browser`, `cors`, `corsHeaders`,
`corsExpose`, `corsMethods`, `corsMaxAge`, `corsCredentials`, `token`,
`allow`, `listen`, `cookieJar`, `autoToken`, `windowsAuth`, `windowsUser`, `windowsPassword`,
`forwarded`, `maxBody`, `timeout`, `maxConnections`, `maxRequests`, `connectionLifetime`, `retry`, `tls`, `rewriteBody`, and `sites`
in the `--routes` format. The other options
(`--check`, `--workspace`, `--quiet`, the individual browser flags, header rules, `--record`/`--replay`)
are command-line only. The certificate, `insecure`, proxy, CA files, revocation, `tlsMin` and
`connectTimeout` come from the profile's top-level fields; the top-level `timeout`, `workspace`,
`retry` and `headers` do not apply to `serve` (its own `retry` does). A typed flag wins: a typed list (`--allow`,
`--cors <origins>`, `--ca-file`) replaces the profile's, typed Windows credentials replace the
profile's as a pair, and sites typed on the command line replace the profile's list. See
[Configuration](27-Configuration.md).

### Access control

| Option | Default | What it does |
|---|---|---|
| `--token <value>` | none | Require callers to send this token as `Authorization: Bearer <value>` or `X-Certapi-Token: <value>`. Anything on the machine can reach a loopback port, so this is how you stop *other* local processes using your certificate. The token header is stripped before the request is forwarded and never recorded; a CORS preflight is answered without it, because a browser cannot attach a header to one |
| `--windows-auth` | off | Answer an upstream's Negotiate/NTLM challenge on the caller's behalf, as the signed-in account — so a browser on another machine, or a script with no Windows identity, reaches an IWA-protected site through the gateway. Aliases: `--ntlm`, `--negotiate` |
| `--windows-user <DOMAIN\\user>` / `--windows-password <pw>` | none | The same with named credentials instead of the signed-in account |

### Serving over HTTPS

| Option | Default | What it does |
|---|---|---|
| `--tls` | off | Serve HTTPS on 127.0.0.1 with a generated gateway certificate. Needed when the page calling it is itself HTTPS, since a secure page cannot call a plain-HTTP origin |
| `--tls-trust` | off | Also install that certificate into `CurrentUser\Root`, so the browser accepts it without a warning. Only with `--tls` |
| `--tls-untrust` | — | Remove the current gateway certificate and every earlier one this tool generated from `CurrentUser\Root`, and exit. The HTTP.sys port binding is left in place |
| `--h2-listener` | off | Serve via the native HTTP/2 + HTTP/1.1 + gRPC trailer-preserving listener (ALPN `h2` with `--tls`, or prior-knowledge `h2c` without `--tls`) instead of `HttpListener`, with no `netsh` URL reservation required. Cross-site browser requests are refused as on the default listener. gRPC calls go to an `http://` site over HTTP/2 and everything else over HTTP/1.1; add `--http2` for a site that speaks only HTTP/2. A request body is held in memory until it is whole, so one over 64 MB is refused with `413` unless `--max-body` sets another limit, up to 2 GB. An HTTP/1.1 request with a chunked body gets a `501`: send it with `Content-Length` or over HTTP/2 |

### Record and replay

Two ends of one HAR format: capture a session live, replay it offline.

| Option | Default | What it does |
|---|---|---|
| `--record <file.har>` | none | Write every forwarded exchange of this session to the archive on Ctrl+C, replacing the file. It is written beside the old one and moved into place, so an interrupted save never leaves half a file. A missing folder is made; a file that cannot be written is refused at the start and by `--check` (exit 3). If it cannot be written at the end, the recording is kept in the temporary folder, a warning names the file, and the exit code is 1. Not with `--replay` |
| `--record-include-secrets` | off | Keep credential values in that recording; by default the same credential headers [`send --har`](#capturing-the-exchange) redacts are redacted. Only valid with `--record` |
| `--replay <file.har>` | none | Answer from a recorded archive **without ever contacting the upstream** — a whole backend, offline, for a demo, a flight, or a test suite that must not touch production. The browser options and the response header rules act on a recorded answer as on a live one |

### Browser accommodations

A cross-host redirect — a 3xx whose `Location` names another mount, or a host on the `--allow`
list — comes back through that mount or `/_/https://host/…` when `--rewrite-location` is on, so a
login → app → login hop chain stays on the gateway and the certificate. A `Location` the gateway
cannot serve is left as written and logged.

So a page on another origin can call the upstream through the gateway.

| Option | Default | What it does |
|---|---|---|
| `--browser` | off | The bundle: `--cors`, `--rewrite-cookies`, `--rewrite-location`, `--allow-upgrade`, `--rewrite-origin`, `--strip-csp` and `--referer-fallback` at once. `--cookie-jar` and `--auto-token` stay opt-in |
| `--cors [<origins>]` | off | Answer CORS preflights at the gateway and add the response headers a browser needs. With no value, for pages on this machine only (`localhost`, `*.localhost`, a loopback address); with a comma-separated list, for exactly those origins. Requests from any other origin are refused with `403`. A path typed after an origin is dropped; a wildcard or a name without a scheme is a usage error |
| `--cors-max-age <n>` | `600` | How long a browser may cache a preflight answer, in seconds. Only with `--cors` (or `--browser`) |
| `--cors-headers <list>` | echo | The request headers every preflight is told it may send, comma-separated (repeatable), instead of echoing whatever it asked for. A header outside the list is then refused by the browser, which is how you find out which ones a front end really needs. Only with `--cors` |
| `--cors-expose <list>` | every upstream header | The response headers a script may read (`Access-Control-Expose-Headers`), comma-separated (repeatable), instead of all of them. Only with `--cors` |
| `--cors-methods <list>` | echo | The methods every preflight is told it may use, comma-separated (repeatable), instead of the one it asked about. Only with `--cors` |
| `--cors-no-credentials` | off | Leave out `Access-Control-Allow-Credentials`, so a page's credentialed fetch fails as it would against a server that does not allow credentials. Only with `--cors` |

When an upstream answers CORS itself, `--cors` still replaces its `Access-Control-*` headers (two
`Access-Control-Allow-Origin` values would be refused by the browser), and the log says so once per
site, with the origin the upstream had named.
| `--rewrite-cookies` | off | `Set-Cookie` loses `Domain=` and `Secure`, and `SameSite=None` becomes `Lax` — so a cookie issued for the real origin is actually kept by a browser talking to loopback |
| `--rewrite-location` | off | A 3xx `Location` (and a `Refresh` header's URL) pointing at the upstream comes back pointing at the gateway, and a path alone (`/next`) gets the site's mount in front of it, so a redirect does not walk the browser out of the tunnel |
| `--rewrite-origin` | off | `Origin` and `Referer` on a forwarded request point at the upstream instead of at the gateway, so a login form's CSRF check sees the host it expects. In the `--browser` bundle |
| `--strip-csp` | off | Drop `Content-Security-Policy` (and `-Report-Only`) from responses: a policy written for the upstream's own origin blocks every fetch a page makes through the gateway. In the `--browser` bundle |
| `--rewrite-body` | off | Upstream URLs written into HTML, CSS, JavaScript, JSON and XML bodies point back through the gateway, mapped as a `Location` is (JSON's escaped slashes stay escaped). JSON and XML only with a `Content-Length` (streamed ones are relayed as they arrive). Only `gzip`, `deflate` and `br` are decoded, and a rewritten body is sent decompressed; a body that is unchanged, over 32 MB, not UTF-8, corrupt, or in another or stacked encoding passes untouched. Not in `--browser`; profile field `rewriteBody` |
| `--referer-fallback` | off | A path nothing owns, from a page the gateway served (`/static/app.js` requested by a page under `/app`), is sent with a 307 to the same path under that page's mount, read from the `Referer`. For the application that writes absolute paths; `--vhost` makes it unnecessary. In the bundle |
| `--cookie-jar [<file>]` | off | Keep upstream cookies **on the gateway**, stored against the real upstream URL with `Domain` intact, and send them on every forwarded request (HTTP and WebSocket) to a matching host, alongside what the browser sent (the browser's value wins for a name both have). A browser stores every cookie against the gateway's one origin, so a `Domain=.corp` session set by `login.corp` never reaches `app.corp` on its own; this is how a multi-step login across hosts completes. Memory only unless a file is named: then the jar is loaded at start and written at shutdown, **encrypted for your Windows user (DPAPI)** and never in the clear, so a session survives a restart without sitting readable on disk. Where the machine cannot encrypt, the file form is refused up front. Not in the bundle |
| `--auto-token` | off | Attach `Authorization: Bearer …` from a token captured earlier for the upstream's origin (automatically by `send` or `run`, or with `token --save`) when the request carries none of its own. Not in the bundle |
| `--allow-framing [<origins>]` | off | Let a page be embedded in a frame (a dev shell, a portal, Storybook): `X-Frame-Options` and any CSP `frame-ancestors` are dropped and replaced with `frame-ancestors 'self'` plus pages on this machine (`localhost`, `127.0.0.1`, `[::1]`, `*.localhost`, any port) — or exactly the origins listed (comma-separated, repeatable; `*` ports and `*.` subdomains allowed). Not in the bundle, since it lowers a page's clickjacking guard |
| `--allow-upgrade` | off | Relay WebSocket connections to the upstream as well. An upgrade reaches the upstream the way a request does — same proxy, bypass list, pins, `--ca-file` and certificate — and carries the browser's upgrade headers (Cookie, Authorization, Origin, custom), the request header rules, the `--auto-token` token and every offered subprotocol; the browser is told the one the upstream chose. An upstream that refuses, or does not answer within `--timeout` (30 s unless it is given), closes the browser's connection with code 1011, and the log says why. The upstream's close codes 1012 to 1014 arrive as 1001 or 1011, with the original code in the reason |

**Always, whatever the flags.** Headers that would leave lasting state on the gateway's own origin
— where every site and every later session lives — are dropped from responses:
`Strict-Transport-Security` (HSTS ignores ports, so it would pin `localhost` to https for every
other tool on the machine), `Alt-Svc`, `NEL`, `Report-To`, `Reporting-Endpoints`,
`Public-Key-Pins` (and `-Report-Only`) and `Expect-CT`. While every site shares one origin (no
`--vhost`), `Service-Worker-Allowed` and `Clear-Site-Data` are dropped too: one site must not
claim a service worker scope over, or wipe the storage of, the others. Over plaintext a CSP keeps
everything but `upgrade-insecure-requests` and `block-all-mixed-content`, which would send the
page's own requests to an https port nothing answers, and a cookie's `Partitioned` attribute is
dropped (it requires `Secure`). `--rewrite-location` also rewrites the URLs in `Link` and
`Content-Location`.

### Header rewriting

| Option | Default | What it does |
|---|---|---|
| `--request-header "Name: value"` | none | Set a header on the request before it reaches the upstream. Repeatable |
| `--remove-request-header <name>` | none | Strip a header from the request. Repeatable. Removal wins over a `--request-header` naming the same header |
| `--response-header "Name: value"` | none | Set a header on the response before it reaches the caller. Repeatable |
| `--remove-response-header <name>` | none | Strip a header from the response. Repeatable. Removal wins over a `--response-header` naming the same header |
| `--print-pac` | off | Print a PAC script (`FindProxyForURL`) that sends the configured upstream hosts and `--allow` patterns to a proxy on `127.0.0.1:<port>`, and exit without starting. `serve` is a gateway that callers address directly, not a proxy, so the script needs a real one on that port: `certapi mitm --port <port>` |

`/_certapi/status` joins `/_certapi/health` and `/_certapi/routes`, adding per-site client certificate expiry countdowns.

An upstream pinned with [`trust add`](#trust) is reachable without `--insecure`.

---

## call

```
certapi call <openapi.json> <operationId | "METHOD /path"> [--param name=value …] [send options]
certapi call <openapi.json> --list
```

Call one operation from an OpenAPI 3 or Swagger 2 document (JSON) by its `operationId`, without
assembling the URL by hand, and check the response against what the document promises.

Each `--param name=value` goes where the document puts that parameter — substituted into the path,
added to the query, sent as a header or a cookie — and a **required** parameter that is missing
stops the call (exit 2) before anything is sent, and so does a path parameter that is empty, `.` or
`..`, which would call another path. A name given again adds a value to a parameter
the document makes a list, written the way it says (`tags=a&tags=b` by default, `tags=a,b` with
`explode: false`); for any other parameter it is refused. The base URL is the operation's `servers`
entry, else its path's, else the document's first (or Swagger 2's `schemes`/`host`/`basePath`);
`--server` replaces it. A `{{variable}}` in the base URL resolves like any other.

A body given with `-d` or `--data-file` is sent as the type the document gives, unless
`--content-type` or a `Content-Type` header says otherwise; `--data-urlencode` and `-F` build a form.
Swagger 2's `formData` parameters are `--param`s too, and make up the form.

After the call, unless `--no-validate`: the status must be one the operation lists (an exact code,
a range such as `4XX`, or `default`), and the body must match the JSON Schema documented for that
status — the same check as [`--assert "body $ schema @<file>"`](#testing), with `$ref`s resolved within the
document. A mismatch is exit 1 and names the failing rule. The answer to a `HEAD` request, a 204 and
a 304 have no body, so only their status is checked. A required property that is marked
`writeOnly`, such as a password, belongs to the request, so an answer without it passes. A `$ref` to
another file, or to a place the document does not have, is named in a warning, and any value passes there.

| Option | Default | What it does |
|---|---|---|
| `--param <name=value>` | none | A parameter, by its name in the document. Repeatable; the same name again adds a value to a list |
| `--server <url>` | the document's | The base URL to call instead of the one the document gives |
| `--no-validate` | off | Send only; do not check the status and body against the document |
| `--list` | off | List the document's operations (`operationId  METHOD /path`) and exit |

Everything [`send`](#send) takes works here too and means the same — `-d`/`--data-file` for the
body, the [certificate](#certificate-options), [transport](#transport-options) and
[variable](#variable-options) blocks, authentication, `-H`, `-o`, `--json`, `-w`, `--assert`,
`--har`. `"GET /pets/{petId}"` names an operation that has no `operationId`. `--watch` and `--all-ips`
do not check the answers against the document, so they need `--no-validate`.

---

## tls

```
certapi tls <host[:port] | url> [options]
```

Handshake with **any** TLS service — HTTPS, LDAPS, SMTPS/IMAPS, a database, a message broker — and
report what it showed: the protocol and cipher agreed, ALPN, the server's chain (subject, issuer,
validity, key, subject alternative names, thumbprint, and the SPKI SHA-256 that
[`--pinnedpubkey`](#trust-and-tls) takes), whether the chain is trusted here and why not, and
**whether the server asked for a client certificate — with the list of issuing CAs it will
accept**. That list is the answer to "which of my certificates will this server take?": pick one
issued by a CA it names. A Windows server sends no list by default (its `SendTrustedIssuerList`
setting is off), and then the report says "any issuer". With `--cert`, the report says whether
yours was sent and whether the server then refused it. A server judges the client's certificate
only after the client has finished its side of the handshake, so a refusal shows as the
connection being ended just after it: `refused … it did not accept the certificate sent`, or,
with no `--cert`, `refused … it requires a client certificate`. Nothing is sent after the
handshake. The port defaults to 443 (or the STARTTLS protocol's plain port).

| Option | Default | What it does |
|---|---|---|
| `--starttls <proto>` | none | Speak the protocol's plain-text opening and upgrade to TLS: `smtp` (25), `imap` (143), `pop3` (110), `ftp` (21), `ldap` (389, the StartTLS extended operation) or `postgres` (5432, the SSLRequest) |
| `--alpn <a,b>` | none | Offer these application protocols (`h2,http/1.1`, `mqtt`, `x-amzn-mqtt-ca`) and report the one chosen |
| `--sni <name>` | the host | Send this server name instead |
| `--ja4` | off | Compute JA3, JA4, and JA4S TLS fingerprints, probe Post-Quantum `X25519MLKEM768` (`0x11ec`), and report corroborated middlebox indicators |
| `--http3` | off | Probe over QUIC / HTTP/3 (UDP, ALPN `h3`) using `msquic` instead of TCP TLS (cannot be combined with `--starttls`) |
| `--timeout <seconds>` | `15` | Give up after this long |
| `--json` | off | The report as JSON |

Accepts the [certificate](#certificate-options) block without `--insecure` (an untrusted server is
shown, not refused) and the routing and TLS [transport options](#transport-options) (`--connect-to`,
`--interface`, `--resolve`, `-4`/`-6`, `--tls-min`, `--ca-file`, `--pinnedpubkey`). A server whose key is
not one of the pins is reported as not trusted. A proxy is never used: this is not HTTP. Exit 0 when the handshake
completes, 1 when it fails or the certificate offered is refused — the report still says how far
it got. An untrusted chain is reported,
not fatal: this command is for looking at it.

---

## crawl

```
certapi crawl <url> [options]
```

Walk a site from `<url>` by its links, with your client certificate, and report every page and
resource reached: status, time, size, and which page linked to it. Broken links — 4xx, 5xx, no
answer — are listed at the end and make the exit code 1, so a crawl is a site check for CI. Links
are read from HTML (`href`, `src`, `srcset`, `action`, `poster`, `data-src`, a `<base>`) and from
stylesheets (`url(…)`); redirects are reported and their target is followed like a link. Each URL
is fetched once. Ctrl+C ends the crawl early: what was reached is reported, the summary says how many found
URLs were not visited, and the exit code is 1. A page that could not be read or saved, and an address that
an `--include` or `--exclude` pattern took too long on, are named and make it 1 too.

| Option | Default | What it does |
|---|---|---|
| `--depth <n>` | `3` | How many links away from `<url>` to go |
| `--max-pages <n>` | `500` | Stop after this many URLs |
| `--scope <s>` | `path` | What may be fetched: `path` — under `<url>`'s folder; `origin` — the same scheme, host and port; `host` — the host on any port or scheme. A link outside the scope is not followed, so the client certificate never goes anywhere the scope does not name, and links to other sites are not checked |
| `--include <regex>` | none | Only fetch URLs matching this, as the crawl shows them (`/a%20b`) or decoded (`/a b`). Repeatable |
| `--exclude <regex>` | none | Never fetch URLs matching this — `logout` first of all. Repeatable |
| `--parallel <n>` | `4` | Requests at once, at most 32 |
| `--delay <ms>` | `0` | Wait this long between requests on each worker, to go easy on a fragile server |
| `--no-robots` | off | Ignore `robots.txt`, which is otherwise read and obeyed (the `*` group, longest match wins) |
| `--mirror <dir>` | none | Save every body under `<dir>/<host>/<path>` — a folder's page as `index.html`, a non-default port as `host_port` — for an offline copy of an internal site. Links are left as written. Names are cleaned so nothing can be written outside `<dir>`. Every page gets a file of its own: a name longer than 120 characters is cut and gets a short hash, and so does one that another page already has, since Windows ignores case. A page that could not be saved is named, and the exit code is 1 |
| `--json` | off | One JSON object per URL (JSON Lines) instead of the table. The password of a `user:password@` address is left out, and the value of a credential in a query (`?api_key=…`) reads `REDACTED`, as in the table |
| `-H, --header "k: v"` | none | Send this header with every request. Repeatable |
| `--bearer <token>`, `-u, --basic <user:password>`, `-b, --cookie <cookies>` | none | Authentication, as on [`send`](#send) |

Accepts the [certificate](#certificate-options) and [transport](#transport-options) blocks.

---

## browse

```
certapi browse <url> [options]
```

Load a page in a real browser engine — Microsoft Edge WebView2, which Windows 10 and 11 include —
with **every request the page makes** (the document, scripts, stylesheets, images, `fetch` and XHR)
sent by certapi with your client certificate, and save what it rendered. For the portal or
single-page app that only works with a certificate, where [`send`](#send) shows the HTML shell and
nothing else. With no output option, a summary of the load (status, final URL, title, request
count, time) is printed.

| Option | Default | What it does |
|---|---|---|
| `--screenshot <file>` | none | Save a PNG (or `.jpg`) of the viewport |
| `--full-page` | off | With `--screenshot`, capture the whole page, not just the viewport |
| `--pdf <file>` | none | Print the page to PDF, backgrounds included |
| `--landscape` | off | With `--pdf`, landscape pages |
| `--html <file\|->` | none | Save the rendered DOM — after scripts ran — or `-` for stdout |
| `--script <js>` | none | Run JavaScript after the page settles and print its result as JSON (`@file` reads it from a file): `--script "document.title"`, `--script "[...document.querySelectorAll('a')].map(a => a.href)"`. A script that ends with an error prints it on stderr, and the exit code is 1 |
| `--wait <ms>` | `500` | Extra time after the page loads, for scripts that render late |
| `--wait-for <selector>` | none | Wait until this CSS selector matches an element — the robust way to wait for a single-page app |
| `--timeout <seconds>` | `30` | Give up after this long |
| `--width <px>` / `--height <px>` | `1280` / `800` | The viewport |
| `--user-agent <ua>` | WebView2's | Replace the browser's user agent |
| `-H, --header "k: v"` | none | Add a header to requests **to the page's own origin** — never to third-party origins the page loads from. Repeatable |
| `--bearer <token>` | none | `Authorization: Bearer <token>`, own origin only |
| `--show` | off | Show the browser window instead of rendering off-screen |
| `--user-data <dir>` | a fresh temporary folder | Keep cookies and storage in this folder between runs, so a login carries over |
| `-v, --requests` | off | List each request the page made, with its status, on stderr |
| `-q, --quiet` | off | No progress notices |

Accepts the [certificate](#certificate-options) and
[streaming transport](#transport-options-streaming-subset) blocks, and `--insecure`. Windows only.
Exit 0 when the page loaded with a status below 400, 1 otherwise.

---

## signalr

```
certapi signalr <hub-url> [options]
```

Connect to an ASP.NET Core **SignalR** hub, or Azure SignalR Service, over WebSockets with your
client certificate: negotiate, complete the JSON hub-protocol handshake, call hub methods, and
print the events the hub sends. An Azure SignalR redirect (negotiate answering with a `url` and an
`accessToken`) is followed automatically, and the connection is kept alive with pings.

| Option | Default | What it does |
|---|---|---|
| `--invoke "Method [args]"` | none | Call a hub method and wait for its result, printed as JSON. The arguments are a JSON array, or one JSON value for a single argument: `--invoke 'SendMessage ["ann", "hello"]'`, `--invoke 'Join "room-1"'`. Repeatable; run in order. A `HubException` is printed and makes the exit code 1 |
| `--send "Method [args]"` | none | Call a hub method without waiting for a result. Repeatable |
| `--stream "Method [args]"` | none | Call a streaming hub method (`IAsyncEnumerable<T>` or a channel); each item is printed as it arrives |
| `--on <event>` | all | Print only these client events. Repeatable |
| `--count <n>` | none | Stop after *n* events. A hub that closes the connection cleanly before that is no failure (exit 0) |
| `--seconds <n>` | none | Stop after *n* seconds |
| `--access-token <token>` | captured, if any | Bearer token for negotiate and the WebSocket — what a JavaScript client's `accessTokenFactory` returns |
| `-H, --header "k: v"` | none | Extra header on negotiate and the handshake. Repeatable |
| `--skip-negotiation` | off | Open the WebSocket straight away, for a hub configured with `SkipNegotiation` (implied by a `ws://`/`wss://` URL) |
| `--json` | off | Print every hub record as raw JSON; of the events, only those `--on` names |
| `-q, --quiet` | off | No connect and close notices |
| `--workspace <file>` | live state | Read trust pins and captured tokens from a workspace file |
| `--no-auto-token` | off | Do not use a captured bearer token |

With `--on`, `--count` or `--seconds`, or with no calls at all, the command keeps listening until
the limit, the hub closes, or Ctrl+C; otherwise it exits once every call has finished. Events print
as `Event arg1 arg2`, each argument as JSON. A hub method that asks this client for a result is
answered with an error rather than left waiting. Accepts the [certificate](#certificate-options)
and [streaming transport](#transport-options-streaming-subset) blocks, and `--insecure`. WebSockets
only: a hub that offers only long polling or Server-Sent Events is reported as such.

---

## mqtt

```
certapi mqtt <broker-url> [options]
```

A small MQTT 3.1.1 / 5.0 client that presents your client certificate — the usual way IoT brokers
authenticate a device (AWS IoT Core, Azure IoT Hub and Event Grid, HiveMQ, EMQX, Mosquitto with
`require_certificate`). Subscribe and print messages, publish, or both.

The URL chooses the wire: `mqtts://host[:8883]` is MQTT over TLS; `wss://host[:443]/path` is MQTT
over a secure WebSocket (subprotocol `mqtt`, path `/mqtt` when none is given); `mqtt://` (1883) and
`ws://` are the plain forms, for a test broker. The WebSocket forms go through any proxy, the system's
included. `mqtts://` and `mqtt://` connect directly unless `--proxy` names an `http://` proxy; any other
kind is refused.

| Option | Default | What it does |
|---|---|---|
| `-t, --topic <filter>` | none | Subscribe to a topic filter; `+` and `#` wildcards. Repeatable |
| `--publish <topic>` | none | Publish to this topic: each `-m`, or each line piped on stdin, as it arrives |
| `-m, --message <text>` | none | A message to publish; `@file` reads a file byte for byte. Repeatable |
| `--retain` | off | Ask the broker to retain the published messages |
| `--qos <0\|1>` | `0` | Quality of service for publishing and subscribing. QoS 1 waits for the broker's acknowledgement of each publish, so a refusal is seen (exit 1) |
| `--count <n>` | none | Stop after *n* messages. A broker that disconnects before that is a failure (exit 1); running out of `--seconds` is not |
| `--seconds <n>` | none | Stop after *n* seconds |
| `--client-id <id>` | `certapi-` + random | The client identifier. AWS IoT policies often allow only the thing's name |
| `--username <name>` / `--password <secret>` | none | MQTT credentials; the password can come from `CERTAPI_MQTT_PASSWORD` instead, and both from the address (`mqtts://user:password@host`). Azure IoT Hub with a certificate wants `--username {hub}.azure-devices.net/{device}/?api-version=2021-04-12` and no password |
| `--mqtt-version <v>` | `3.1.1` | `3.1.1` or `5` |
| `--keepalive <seconds>` | `60` | Pings are sent at three quarters of it |
| `--alpn <protocol>` | none | TLS ALPN on `mqtts://` — AWS IoT on port 443 needs `x-amzn-mqtt-ca` |
| `--json` | off | Each message as `{"topic","payload","qos","retain"}` (`payloadBase64` when the payload is not UTF-8) |
| `-q, --quiet` | off | No connect and subscribe notices |
| `--workspace <file>` | live state | Read trust pins from a workspace file |

Messages print as `topic payload`. A broker that refuses the connection says why (bad user name or
password, not authorized, client identifier rejected…), as does a refused subscription, and an MQTT 5
broker that ends the session with an error (exit 1). Subscribing
keeps listening until `--count`, `--seconds`, the broker disconnecting, or Ctrl+C; publishing only
exits once the messages are sent (and, at QoS 1, acknowledged); Ctrl+C before that says how many went out
and exits 1. Accepts the
[certificate](#certificate-options) and [streaming transport](#transport-options-streaming-subset)
blocks, and `--insecure`. QoS 2 is not supported.

---

## cors

```
certapi cors <url> --origin <origin> [options]
```

Would a browser on `<origin>` be allowed to make this request and read the answer? `cors` checks a
URL the way a browser checks a cross-origin request, with your client certificate:

1. It works out whether the request needs a **preflight** — a method other than GET, HEAD or POST, a
   header a page cannot send without asking (anything but the safelisted `Accept`,
   `Accept-Language`, `Content-Language`, a simple `Range`, and a `Content-Type` of form,
   multipart or text), or a JSON body — and says why.
2. It sends that preflight as a browser does: `OPTIONS` with `Origin`, `Access-Control-Request-Method`
   and `Access-Control-Request-Headers`, and **no cookies or `Authorization`** — the most common
   reason a preflight fails is a server that wants authentication on `OPTIONS`.
3. It sends the request itself with the `Origin` header (only for GET and HEAD unless `--actual`,
   so the check changes nothing on the server).
4. It judges both against the Fetch standard's rules — `Access-Control-Allow-Origin` (exactly one
   value, the exact origin or `*`), `-Allow-Credentials`, `-Allow-Methods`, `-Allow-Headers` (and
   that `*` does not count with credentials and never covers `Authorization`), a 2xx preflight that
   is not a redirect — and lists each rule that passed or failed in words, with notes on
   `Access-Control-Max-Age`, a missing `Vary: Origin`, and a cookie that would be ignored.
5. It says which response headers a script could read (`response.headers.get`): the safelisted ones
   plus `Access-Control-Expose-Headers`.

| Option | Default | What it does |
|---|---|---|
| `--origin <origin>` | **required** | The page's origin: `https://app.example.com`, `http://localhost:3000`, or `null`. A path typed after it is dropped |
| `-X, --method <m>` | `GET` | The method the page's script uses |
| `-H, --header "k: v"` | none | A header the script sets. Repeatable. Headers a page cannot set (`Cookie`, `Host`, `Origin`, `Sec-*`, …) are left out, as a browser would |
| `-d, --data <body>` | none | A body; `@file` reads one. Its content type is `application/json` unless said otherwise |
| `--content-type <ct>` | see `-d` | The body's content type — `text/plain` and the form types need no preflight |
| `--credentials` | off | The page sends credentials (cookies, `fetch(…, {credentials: "include"})`), which tightens every rule |
| `--actual` | off | Also send the request itself for a method other than GET or HEAD. A POST that needs no preflight (a form, plain text, or no body) is not checked at all without it: `cors` says so and exits 1 |
| `--preflight-only` | off | Never send the request itself. One that needs no preflight is then not checked: exit 1, except in a `--from-openapi` sweep that could check others |
| `--preflight-without-cert` | off | Send the preflight **without the client certificate**, as the Fetch standard sends it. A server that demands a certificate during the TLS handshake (nginx `ssl_verify_client on`, IIS *Require*) then refuses the preflight before its CORS policy runs — browsers differ on whether they present one for a preflight, so this is the case to make work |
| `--suggest [<framework>]` | off | After the check, print the **server configuration** that grants exactly what was checked — the origins, the methods and headers that needed a preflight, the response headers a script could not see, credentials, Private Network Access — as an allow-list for `aspnet`, `nginx`, `express`, `spring`, `iis`, `apigateway`, `apim` (Azure API Management), `yarp`, `cloudflare`, `caddy`, `traefik`, `apache`, `fastapi` or `go`, or all of them when none is named. Works with `--audit`, `--from-har`, `--from-openapi`, and `--json` |
| `--max-age <seconds>` | `600` | Preflight `Access-Control-Max-Age` seconds emitted by `--suggest` |
| `--diff <other-url>` | none | Compare the CORS policy of `<url>` against `<other-url>` across every `--origin` × `-X` combination (verdicts, preflight/response headers, readable headers); exit 0 when identical, 1 when they differ or a side gave no answer |
| `--from-har <file>` | none | Check **every cross-origin request in a browser capture** instead of one URL — see below |
| `--from-openapi <file>` | none | Sweep every operation in an OpenAPI 3.x / Swagger 2.0 JSON spec against `--origin` (GET/HEAD in full, unsafe methods preflighted unless `--actual`). Pair with `--base-url <url>` to override the spec's server |
| `--base-url <url>` | spec server | With `--from-openapi`, override the spec's base server URL |
| `--live` | off | With `--from-har`, also re-check each distinct request against the server now, as `cors` checks one: GET and HEAD in full, other methods by their preflight |
| `--private-network` | off | Check **Private Network Access** too: the preflight carries `Access-Control-Request-Private-Network: true`, and the answer must say `Access-Control-Allow-Private-Network: true` — for a page on the internet calling an API on a private or loopback address. Without it, that case is pointed out in a note (current Chrome asks the user for permission to reach the local network instead of sending this preflight) |
| `--audit` | off | **Probe for misconfigurations** instead of checking one request — see below |
| `--json` | off | The result as JSON: the verdict, both exchanges' CORS headers, each rule, the readable headers |
| `-q, --quiet` | off | Only the verdict line |

**Several at once.** `--origin` and `-X` are repeatable (or comma-separated): every combination is
checked and shown as a table — origin, method, the preflight's status, the response's status, the
verdict, and the exit code is 1 if any of them is blocked, or could not be checked because it needs no
preflight and was not sent. `--json` gives an array.

```powershell
certapi cors https://api.corp/orders --origin https://app.corp,http://localhost:3000,https://evil.example -X GET,PUT,DELETE
```

**Redirects** are followed one hop at a time, as a browser follows them. Every hop's response is
CORS-checked (a redirect without `Access-Control-Allow-Origin` stops the browser there), a new
preflight is sent where the new address needs one, a 301/302 turns a POST into a GET and a 303 any
method, `Authorization` is dropped when the redirect leaves the origin, and once a redirect crosses
origins the request carries **`Origin: null`** — so the final server must allow `null` (or `*`).
That last rule is the one that surprises people: an API that redirects to a sign-in host or a CDN
breaks CORS even when both allow the page's origin. A redirected preflight is a failure, as in a
browser. `--max-redirs <n>` and `--no-redirect` from the [transport options](#transport-options)
apply; the hops are in the output and in `--json` (`hops`).

**`--from-har`** takes a capture saved from the browser's developer tools (*Save all as HAR*) and
judges each request that carried an `Origin` different from its own origin — the cross-origin
ones — from what the browser recorded: the preflight when the capture holds it (the browser's
*OPTIONS* entry for the same URL), then the response's CORS headers. A request is taken as
credentialed when it carried cookies (or with `--credentials`), and one the browser recorded no
response for is reported as blocked. `--origin` judges every request as if it came from that page —
how to check a site before moving it to a new origin. One line per request, the reasons under
the blocked ones, and a count; exit 1 if any is blocked. `--live` adds a re-check of each against
the server as it is now, and `--suggest` the configuration that would let them all through.

```powershell
certapi cors --from-har portal.har
certapi cors --from-har portal.har --origin https://new-portal.corp --live --cert "CN=me" --suggest nginx
```

**WebSockets.** A `ws://` or `wss://` URL is checked differently, because CORS does not apply to a
WebSocket: a browser opens one from any page and sends its cookies and client certificate on the
handshake, so the server's own check of the `Origin` header is the only protection. `--origin`
tries a handshake from each origin and says which were accepted (101) and which refused; `--audit`
tries the audit's origins below and grades **cross-site WebSocket hijacking** — any origin, `null`,
a look-alike or plain http accepted. Exit 1 when a handshake is refused (or, for `--audit`, on a
high or medium finding, and when the trusted origin or every origin got no answer).

```powershell
certapi cors wss://api.corp/hub --audit --origin https://app.corp --cert "CN=svc"
```

**`--audit`** looks for the mistakes that let another site read the API's answers. It sends a GET
with each of these origins, and a preflight from a stranger asking for an invented method and
header, and grades what was allowed:

| Probe | Sent as `Origin` | If allowed |
|---|---|---|
| arbitrary origin | `https://certapi-cors-audit.example` | the server reflects any origin — **high** with credentials, medium without |
| null origin | `null` | sandboxed iframes and `data:` URLs, which any site can create, are trusted — high / medium |
| prefix look-alike | `https://certapi-cors-audit` + the trusted host | the check only looks at the end of the name — high / medium |
| suffix look-alike | the trusted host + `.certapi-cors-audit.example` | the check only looks at the start of the name — high / medium |
| unescaped dot | the trusted host with its first dot replaced | the check is a regular expression with an unescaped `.` — high / medium |
| port look-alike | the trusted host on a different port (`:8443` / `:8444`) | the origin check compares hostname without port — medium / low |
| userinfo / underscore / backtick | `@`, `_.`, `%60.` look-alikes | parser/regex bypasses against unanchored checks — high / medium |
| localhost dev origins | `http://localhost`, `http://localhost:3000` (non-local targets only) | forgotten development origins left in production — medium / low |
| plain http | `http://` + the trusted host | anyone on the network path can inject a page there — medium / low |
| subdomain | `https://certapi-cors-audit.` + the trusted host | every subdomain is trusted, so one taken over is enough — low / info |
| trusted origin | the `--origin` given | (expected to be allowed; noted if it is not) |

The audit also flags dynamic `Access-Control-Allow-Origin` responses missing `Vary: Origin` (shared-cache poisoning), credentialed preflight reflection, and—when paired with `--preflight-without-cert`—servers that reject unauthenticated `OPTIONS` preflights at the TLS/auth layer.

The trusted origin is `--origin`, or the URL's own origin when none is given. A
`Access-Control-Allow-Origin: *` is reported as information (with credentials it cannot work at
all), and a preflight that grants whatever it is asked as information. "With credentials" matters
most for a mutual-TLS API: a browser presents the client certificate only on a credentialed
request, so an origin the server reflects *with* `Access-Control-Allow-Credentials: true` can read
anything the certificate can. Only GET and OPTIONS are sent. Exit 1 on a high or medium finding, and
when a request got no answer, because the audit is then incomplete; `--json` gives the probes, the
findings and `incomplete`, `-q` the worst finding only.

```powershell
certapi cors https://api.corp/me --audit --origin https://app.corp --cert "CN=svc"
```

Accepts the [certificate](#certificate-options) and [transport](#transport-options) blocks. Exit 0
when a browser would allow it, 1 when it would block it — so it works as a CI check on an API's
CORS policy.
[`send --origin`](#request) gives the response half in passing, and [`mock --cors`](#mock) is a
server to try a front end against.

---

## mcp

```
certapi mcp [options]
```

Run a Model Context Protocol server on stdio, so an AI agent can make mutual-TLS calls **through**
this tool without ever holding the certificate. See [MCP Server](20-MCP-Server.md).

Accepts the [certificate](#certificate-options) and [transport](#transport-options) blocks.

| Option | Default | What it does |
|---|---|---|
| `--cert <thumbprint or subject>` | none | The certificate every tool uses. **Pinned at startup — the agent cannot change it**, which is the security model: the agent chooses requests, you choose the identity |
| `--allow <host>` | any host, with a warning | An allowed upstream host. **Repeatable, and the allowlist is the boundary**: a URL must match one of these or be a subdomain of it, so an agent cannot be talked into calling somewhere else. Without `--allow` every host is allowed and the startup line says so |
| `--allow-any` | off | Allow every host on purpose: the start-up warning becomes a plain note. Refused beside `--allow` |
| `--read-only` | off | Enforce read-only policy across all MCP tools (allows `GET`/`HEAD`/`OPTIONS` and read-only GraphQL `query`; blocks mutating HTTP, GraphQL mutations, outbound `ws_exchange`, mutating `cors_check`, and `diff_env` mutations). A header that asks for another method (`X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`) is judged as that method. Also enabled automatically under `--safe-mode` |
| `--allow-path <glob>` | all paths | Allow only canonical URL paths matching this glob (repeatable, e.g. `/v1/**`). Rejects encoded slashes (`%2f`/`%5c`) and `..` traversals |
| `--deny-path <glob>` | none | Deny canonical URL paths matching this glob (repeatable; deny wins over allow, e.g. `/admin/**`). Rejects encoded slashes (`%2f`/`%5c`) and `..` traversals. A path is also compared without its `;parameters`: `/admin;a=1/x` is denied as `/admin/x` |
| `--redact-pii` | off | Centrally redact `Authorization`, `Cookie`, `Set-Cookie`, signed/unsigned JWTs, SSNs, Luhn-validated payment cards, and emails across all tool outputs and `resources/read` before caching or stdout. A card number written as a JSON number is found too |
| `--redact-regex <pattern>` | none | Additional pre-LLM redaction regex compiled with `RegexOptions.NonBacktracking` (repeatable; validated at startup — lookarounds/backreferences exit `2`). JSON numbers are compared as well as text |
| `--summarize-above <size>` | off | Distill valid non-truncated JSON response bodies larger than this size (e.g. `16k`) into a bounded per-session LRU handle (`max 16 entries / 32 MiB`) queryable via `query_response` |
| `--preset <name>` | none | Apply a guardrail preset: `safe` turns on `--read-only`, `--redact-pii`, `--summarize-above 16k` (if unset), and `--max-calls 100` (if unset) |
| `--max-calls <n>` | unlimited | Hard cap on tool calls for this session (`session_summary` remains readable when the breaker trips) |
| `--rate-limit <n>` | unlimited | Maximum tool calls permitted per sliding 60-second window |
| `--budget-bytes <size>` | unlimited | Cumulative response output byte ceiling across the session (e.g. `512k`, `2m`) |
| `--dry-run` | off | Enforce host, path, read-only, cert, and variable policies and return a redacted request preview without opening a network socket |
| `--audit-log <file>` | none | Operator-pinned append-only SHA-256 hash-chained JSONL audit log (arguments are SHA-256 hashed; raw secrets are never written). A call that cannot be logged is refused, so nothing is done without an entry |
| `--verify-audit <file>` | none | Verify an audit JSONL file offline and exit (`0` intact, `1` tampered, `3` missing/unreadable) |
| `--record-cassette <file>` | none | Operator-pinned `.certsnap` replay cassette capturing redacted HTTP exchanges from this session |
| `--http <port>` | stdio | Serve loopback-only Streamable HTTP (`http://127.0.0.1:<port>/mcp`) with constant-time Bearer auth and strict Host/Origin checks instead of stdio; zero admin rights |
| `--http-token <tok>` | `CERTAPI_MCP_TOKEN` or random | Bearer token for `--http` (prefer `CERTAPI_MCP_TOKEN`; auto-generated if omitted; refused by `--print-config`) |
| `--self-check` | off | Verify pinned cert, allowlist, DLP policy, embedded handbook, and run an in-memory JSON-RPC round-trip (`initialize`, tools, prompts, templates, policy, `wiki_search`), then exit (`0` ok, `1` failed) |
| `--cassette <file>` | none | Pin a `.certsnap` cassette at launch for `cassette_inspect` and `export_sdk` (agents never pass arbitrary host file paths) |
| `--openapi <file>` | none | Pin an OpenAPI JSON spec at launch for `export_sdk` (max `16 MiB`; agents never pass arbitrary host file paths) |
| `--timeout <seconds>` | `100` | Upstream timeout for `send_request`, and the longest `ws_exchange` or `sse_read` listens; a saved request may carry its own |
| `--max-body <size>` | `1m` | The most of a response body a tool result carries; the rest is not read, and the result says `"truncated": true`. `k`/`m`/`g` suffixes |
| `--workspace <file>` | live state | Load saved requests, environments and chains from a workspace file, so the agent can run things you prepared |
| `--no-auto-token` | off | Do not capture or reuse bearer tokens across the session's calls |
| `--insecure` | off | Ignore upstream certificate errors (internal certificate authorities) |
| `--print-config <host>` | none | Print the host configuration block (stdio, or Streamable HTTP when `--http` is set) for `claude` (`claude-desktop`, `claude-code`), `vscode` (`code`), `cursor`, `windsurf`, `zed`, `antigravity`, or `codex` (TOML), then exit without starting. Global options such as `--safe-mode` and `--config` are kept. File paths are made absolute; secrets (`--cert-password`, `--cert-pin`, `--proxy-user`, `--http-token`, a `--proxy-header` with a credential) are refused |

The retry options `--retry`, `--retry-on` and `--retry-delay` work here with the same rules as
[`send`](#send).

MCP tools never follow a redirect: a 3xx comes back as itself, and each hop would be a separate
call checked against the allowlist.

The server runs until stdin closes or Ctrl+C; a second Ctrl+C quits at once.

Secrets are never handed to the agent: a captured token's *value* is withheld and only its
existence reported — the same stance [`export workspace`](#export) takes.

---

## doctor

```
certapi doctor <url> [options]
```

Diagnose a connection **one stage at a time** — URL, proxy decision, DNS, TCP, the proxy tunnel,
the TLS handshake, then an HTTP GET — and report the stage that broke rather than one error line.
Every stage is timed. See [Troubleshooting](23-Troubleshooting.md#start-here-certapi-doctor).

Accepts the [certificate](#certificate-options) and
[streaming transport](#transport-options-streaming-subset) blocks.

| Option | Default | What it does |
|---|---|---|
| `--json` | off | The whole report as JSON, for scripts |
| `-q, --quiet` | off | Only print stages that failed or carry advice |
| `--origin <origin>` | none | Add a **cors** stage at the end: once the request gets through, would a page on this origin be allowed to read it? Checked with credentials when a certificate is given, because a browser presents a client certificate only on a credentialed request. Its advice names the [`cors`](#cors) command that checks the preflight too |
| `--md <file>` | none | Also write the diagnosis as a markdown note: the stage table with timings, every detail line, the advice, and — the part worth keeping — the acceptable client-certificate authorities and any TLS-interception finding, **verbatim** |
| `--md-vault <folder>` | none | File it as `certapi/investigations/<host>-<timestamp>.md` instead. **A new note per run**: a diagnosis is history, so nothing overwrites a past one |
| `--md-open` | off | Open the written note afterwards. If nothing is registered for `.md` it prints the path rather than failing |
| `--include-secrets` | off | Keep credential-looking query values in the note, redacted by default because vaults sync |
| `--server-cert-out <file.pem>` | none | Save the server's leaf certificate as PEM |
| `--chain-out <file.pem>` | none | Save the server's full presented certificate chain as PEM |
| `--check-revocation` | off | Run an online OCSP/CRL revocation check on the server certificate during the TLS stage. The `revocation (online):` line gives the answer the connection was judged by — `good`, `Revoked` or `RevocationStatusUnknown` — also for a certificate that only `--ca-file` or a pin vouches for |
| `--ja4` | off | Include JA3, JA4, and JA4S TLS fingerprints, Post-Quantum `X25519MLKEM768` probe, and middlebox inspection heuristics in the `tls` stage |
| `--http3` | off | Diagnose over QUIC / HTTP/3 (UDP, ALPN `h3`) using `msquic` instead of TCP TLS (cannot be combined with `--proxy`) |
| `--html-report <file>` | none | Write a self-contained offline Cyclorama Dawn HTML5 diagnostic report with the live concentric SVG seal and secret redaction |

**What it reports that an ordinary request cannot:**

- **The certificate authorities the server accepts client certificates from**, matched against the
  certificates you actually have — "none of your 3 are issued by any of those" is usually the whole
  answer, and it is only visible during a handshake.
- **Whether this network is decrypting TLS in the middle**, and why that matters: a client
  certificate cannot survive an intercepting proxy.
- **Which proxy the machine picks for this URL**, including one a PAC script chose, and what the
  proxy said if it refused — including the authentication schemes offered on a 407. The stages speak to
  `http://` proxies; for `https://` and SOCKS ones the proxy stage says so, and nothing is sent to them.
- On a DNS or TCP failure, **whether the internet is reachable at all**, distinguishing a captive
  portal from a host that needs the VPN.

**Every stage is bounded.** TCP gets `--connect-timeout`, the TLS handshake 30 s (or
`--connect-timeout` when that is longer), the HTTP answer 100 s: a port that accepts the connection and never speaks
TLS is reported as such rather than waited on. `--tls-min` applies to the handshake as it would to
a send.

**The server certificate is judged as [`send`](#send) judges it** with the same options: `--ca-file`,
`--insecure`, `--check-revocation` and the certificates pinned with [`trust`](#trust) all count, and the
report says which of them vouched for it. A certificate that `send` would refuse fails the tls stage,
with the reason. Only the given address is checked: redirects are not followed.

A note that cannot be written warns without changing the exit code. Exit 0 when every stage passed,
1 when one failed.

---

## proxy

```
certapi proxy [<url>] [--json]
```

What this machine is configured to do about proxies, and — with a URL — which proxy it would
actually use for that address.

| Option | Default | What it does |
|---|---|---|
| `--json` | off | The report as JSON instead of text |

With no URL it prints the configuration: automatic detection (WPAD), the configuration-script
address, the static proxy and its bypass list.

With a URL it prints **two answers**: the one Windows' own engine computes by running your PAC
script, and the one .NET computes — which is the one `certapi` follows. **When those disagree, the
disagreement is the finding**, and it explains a request that works in a browser but not here, or
the other way round. A PAC script is JavaScript, so nothing can predict its answer by reading
configuration alone; this runs the real engine rather than guessing.

Exit 0 when the settings could be read, with or without a proxy configured.

---

## connections

```
certapi connections <url> [options]
```

Am I actually reusing connections? Makes the requests and reports which connection each one went
out on. See
[Troubleshooting](23-Troubleshooting.md#am-i-actually-reusing-connections--certapi-connections).

Accepts the [certificate](#certificate-options) and [transport](#transport-options) blocks.

| Option | Default | What it does |
|---|---|---|
| `-n, --count <n>` | `4` | How many requests to send |
| `--parallel <n>` | `1` | How many at a time. Parallel requests need a connection each, so read **requests against connections**, not connections alone |
| `--json` | off | The report as JSON |

Reusing a pooled connection skips a TCP handshake *and* a TLS handshake, which against a remote
endpoint is most of the time a small request takes — and it is otherwise invisible, because the
responses look identical either way. More requests than connections means reuse is working; one
connection per request means it is not, and the usual causes are a server answering
`Connection: close`, a proxy in the way, or a fresh client per request.

**How it knows, and its two limits.** It reads the runtime's own HTTP events — no driver, no
administrator rights, no private API. The runtime emits no connection-closed event this can see, so
the report covers every connection **observed since the command started** rather than a live count
of open sockets; and the listener is process-wide, which is why the report is narrowed to the origin
you asked about, with connections to other origins counted in a closing line rather than hidden.

Exit 0 when the requests were made, 3 when none could be sent.

---

## config

```
certapi config path
certapi config profiles
certapi config show [--profile <name>]
certapi config init [--local | --path <file>] [--name <profile>] [--cert <thumb|subject>] [--proxy <url>] [--force]
```

What configuration is actually in effect. See [Configuration](27-Configuration.md).

| Subcommand | What it does |
|---|---|
| `path` | The configuration file this invocation resolved, **and by which discovery rule** — so you can see whether it came from `--config`, the `CERTAPI_CONFIG` environment variable, the working directory, a parent directory, or your per-user path |
| `profiles` | The profiles the file defines, and which one is the default |
| `show` | The profile in effect, field by field, including its `serve` settings and one line per site. Passwords, tokens, proxy credentials and secret headers print as `(set)` |
| `init` | Write a starter file: one profile, made the default, with the common fields present but commented out and a link to [Configuration](27-Configuration.md). It changes nothing until you uncomment something |

| `init` option | Default | What it does |
|---|---|---|
| `--local` | off | Write `certapi.config.json` in the current directory instead of your per-user file |
| `--path <file>` | per-user file | Write here instead. The global `--config <file>` does the same |
| `--name <profile>` | `default` | The profile's name, written as `defaultProfile` |
| `--cert <thumb\|subject>` | commented out | Fill in the profile's certificate |
| `--proxy <url>` | commented out | Fill in the profile's proxy |
| `--force` | off | Replace an existing file. Without it an existing file is never touched (exit 3) |

`init` works even while the configuration it would replace cannot be read.

Both honour the [global options](#global-options) `--config`, `--profile` and `--no-config`. When a
command behaves in a way you did not expect, `certapi config path` and then `--no-config` are the
two steps that separate "my configuration did this" from "the tool did this".

Exit 0 when the configuration could be read, 3 when a named file does not exist, 2 for usage.

## daemon

```powershell
certapi daemon start [--idle-timeout <seconds>] [--pipe <name>] [--foreground]
certapi daemon status [--pipe <name>] [--json]
certapi daemon stop [--pipe <name>]
```

Manages a lightweight, user-scoped background daemon over a Windows named pipe (`PipeSecurity`
restricted to the current user SID) that keeps pooled HTTP/2 + HTTP/3 connections and unlocked
Windows-store client certificates warm across CLI invocations. It keeps the proxy variables
(`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, …) of the shell it was started from; a `send --warm` from a
shell with others is sent directly, with a note, so restart the daemon there to use it.

| Option | Default | What it does |
|---|---|---|
| `--idle-timeout <seconds>` | `600` | Automatically stop the daemon after this many idle seconds |
| `--pipe <name>` | per-user default | Override the named pipe name |
| `--foreground` | off | Run in the current console instead of detaching |
| `--json` | off | Print `daemon status` as JSON |

A daemon that does not answer within 3 seconds is reported as such: `daemon stop` then exits 1, because
it may still be running.

## completion

```
certapi completion powershell
certapi completion bash
certapi completion zsh
```

Prints a shell completion script for `certapi` (Windows PowerShell 5.1, PowerShell 7, Bash / Git Bash / WSL, and Zsh). Load it for the session, or add the line to your profile to have it every time:

```powershell
certapi completion powershell | Out-String | Invoke-Expression
Add-Content $PROFILE 'certapi completion powershell | Out-String | Invoke-Expression'
```

```bash
source <(certapi completion bash)
source <(certapi completion zsh)
```

What completes:

| Where | What |
|---|---|
| First word | Commands |
| After a command with subcommands | `trust add`, `config show`, `import curl`, … |
| A word starting with `-` | Every option of the command being typed, plus the global options |
| After `-X` | HTTP methods |
| After `--cert` (and `trust --ca`) | Thumbprints and subjects of the certificates in your store |
| After `--profile` | Profile names from the configuration file in effect |
| After `--env` | Environment names from your workspace |
| After `run` | Collection names |
| After `--store`, `--revocation`, `--tls-min`, `--grant`, `--client-auth`, `--tls-mode` | Their fixed choices |

Anything else, such as a path, falls through to the shell's own file completion. The script asks
the binary for each completion, so it stays right after an update. PowerShell, Bash, and Zsh are
supported (`certapi completion powershell | bash | zsh`).

## update

```
certapi update [--check] [--version <tag>] [--force] [transport options]
```

Looks up the latest [release](https://github.com/Real-Fruit-Snacks/certapi/releases) and, when it is
newer than the copy you are running, downloads it and replaces `certapi.exe`, with `msquic.dll`, the
library [`--http3`](#protocol) needs, beside it. A copy that is already current
but has no `msquic.dll` (the exe downloaded on its own) gets just that file. Every file is checked against
the SHA-256 GitHub publishes for it (the asset's digest, or the release's `SHA256SUMS.txt`) before
anything is replaced. A file that does not match is discarded, nothing changes, and the exit code is 1.

Each file also needs valid build provenance: a statement, signed through
[Sigstore](https://www.sigstore.dev/), that a release workflow on this repository's main branch made
the file for that version. Someone who can edit a release can replace a file and its checksum, but not
this proof. Without it nothing changes, and the exit code is 1. The message says whether the file may have
been replaced, GitHub gave no answer (try again later), or GitHub's answer has a form this version can't
read (update by hand, as the message explains). A release workflow also signs files it did not build, once they
match the maintainer's own list of checksums. Releases before 4.0.0 have none; for
those only the SHA-256 is checked, and a note says so. To check a download yourself, use the GitHub CLI:
`gh attestation verify certapi.exe --repo Real-Fruit-Snacks/certapi`.

| Option | Default | What it does |
|---|---|---|
| `--check` | off | Only report. Exit 0 when this copy is current, 1 when a newer release exists |
| `--version <tag>` | latest | Install this release (`v1.93.0` or `1.93.0`), older ones included — the way back from a bad release |
| `--force` | off | Reinstall even when the release is the version already here |
| `--no-app` | — | Does nothing; still accepted so older scripts keep working |

It accepts the [transport options](#transport-options), so a proxy, a PAC file or a private root
works the same as for any request. `GITHUB_TOKEN` or `GH_TOKEN`, when set, goes to the GitHub API
only (never to the download) to lift the hourly limit on anonymous calls.

Windows will not overwrite a running program but will rename one, so the running `certapi.exe`
becomes `certapi.exe.old` and the new file takes its place; the next run deletes the `.old` file.
A copy installed with Scoop says so and points at `scoop update certapi`; a copy not running as `certapi.exe` (`dotnet certapi.dll`) is
refused.

---

## pki

```
certapi pki init   [--dir <path>] [--root-cn <cn>] [--ca-cn <cn>] [--url <base>] [--force] [--json]
certapi pki issue  --cn <name> [--dir <path>] [--san <dns>] [--ip <addr>] [--server-auth] [--client-auth] [--days <n>] [--password <pw>] [--json]
certapi pki revoke <serial> [--dir <path>] [--reason <name>] [--json]
certapi pki list   [--dir <path>] [--json]
certapi pki serve  [--dir <path>] [--port <n>]
```

Self-contained local enterprise PKI lab with Root CA → Intermediate CA → Leaf issuance, signed RFC 5280 CRL generation, live signed RFC 6960 OCSP responder, EST `cacerts` endpoint, and the ACME directory, nonce, account and order replies (no certificate is issued over ACME).

| Option | Default | What it does |
|---|---|---|
| `--dir <path>` | `./pki` | PKI storage directory |
| `--root-cn <cn>` | `certapi Local Root CA` | Root CA Common Name (`init`) |
| `--ca-cn <cn>` | `certapi Local Issuing CA` | Intermediate Issuing CA Common Name (`init`) |
| `--url <base-url>` | `http://127.0.0.1:8890` | Base URL embedded in AIA (`OCSP`) and CDP (`CRL`) extensions |
| `--force` | off | Overwrite an existing PKI directory (`init`) |
| `--cn <name>` | — | Leaf certificate Common Name (`issue`) |
| `--san <dns>` | — | DNS Subject Alternative Name, comma-separated or repeatable |
| `--ip <addr>` | — | IP Subject Alternative Name, comma-separated or repeatable |
| `--server-auth` | on (unless only `--client-auth`) | Include Server Authentication EKU |
| `--client-auth` | off | Include Client Authentication EKU for mTLS |
| `--days <n>` | `365` | Leaf certificate validity period in days, at most to the end of the intermediate CA (five years after `pki init`) |
| `--password <pw>` | none | Optional password protecting exported `.pfx` and PKCS#8 `.key` |
| `--reason <name>` | `unspecified` | CRL revocation reason (`revoke`): `unspecified`, `key-compromise`, `ca-compromise`, `affiliation-changed`, `superseded`, `cessation-of-operation` or `certificate-hold`. A certificate that is revoked already keeps its reason unless another one is given |
| `--port <n>` | `8890` | Port for `pki serve` (`0` picks a free port) |
| `--pkcs11-module <path>` | none | Sign issued certificates, CRLs, or OCSP responses directly via a PKCS#11 hardware CA key |
| `--pkcs11-slot <id>` | first token | PKCS#11 token slot ID (requires `--pkcs11-module`) |
| `--pkcs11-label <label>` | first key | PKCS#11 `CKA_LABEL`, ID hex, or thumbprint selector (requires `--pkcs11-module`) |
| `--cert-pin <pin>` | `CERTAPI_CERT_PIN` | PIN for the PKCS#11 hardware token |
| `--json` | off | Machine-readable JSON output |

---

## audit

```
certapi audit <url> [options]
```

Audits an API endpoint for TLS/mTLS enforcement, legacy TLS 1.0/1.1 acceptance, certificate expiry, security headers, TRACE, CORS reflection/wildcard-with-credentials, JWT integrity (`alg=none` / stripped signature), and BOLA/IDOR identity-swap diffs. A redirect is not followed: every finding is about the address given, and the output names where it leads.

An endpoint that gives no answer was not audited, so the exit code is 1. The proxy, CA files, certificate
and headers of a [configuration profile](27-Configuration.md) apply.

| Option | Default | What it does |
|---|---|---|
| `-X, --method <METHOD>` | `GET` | HTTP method |
| `-H, --header <K: V>` | none | Extra request header (repeatable) |
| `--cert <thumb\|subject>` | none | Client certificate from the Windows store |
| `--store <location>` | `CurrentUser` | Certificate store (`CurrentUser` or `LocalMachine`) |
| `--cert-file <path>` | none | Client certificate from a file |
| `--cert-password <pw>` | none | Password for `--cert-file` |
| `--insecure` | off | Ignore upstream server certificate errors |
| `--origin <origin>` | none | Test CORS posture for this Origin |
| `--token <jwt>` | none | Bearer JWT to inspect |
| `--probe-jwt` | off | Actively probe `alg=none` and stripped-signature JWT acceptance |
| `--swap-token <jwt>` | none | Replay with a second bearer token to detect BOLA/IDOR |
| `--swap-cert <sel>` | none | Replay with a second client certificate to detect BOLA/IDOR |
| `--cert-warn-days <n>` | `30` | Flag server certificates expiring within N days |
| `--no-legacy-tls-probe` | off | Skip active TLS 1.0/1.1 downgrade probe. It needs a direct connection: through a proxy, without an answer in 10 seconds, or on a computer that has both versions switched off, the report says `Legacy TLS 1.0/1.1 not checked` (`CERTAPI-TLS-007`, info) |
| `--probe-pq` | off | Actively probe TLS 1.3 Post-Quantum `X25519MLKEM768` (`0x11ec`) key-exchange support |
| `--sarif <file>` | none | Write SARIF 2.1.0 report for GitHub Code Scanning / Azure DevOps |
| `--html-report <file>` | none | Write a self-contained offline Cyclorama Dawn HTML5 security audit report with grade, severity counts, and filterable findings |
| `--fail-on <severity>` | none | Exit non-zero if any finding is at or above `info`, `low`, `medium`, `high`, or `critical` |
| `--json` | off | Print machine-readable JSON report |

---

## tui

```
certapi tui [<url>] [options]
```

Full-screen zero-dependency VT100/ANSI terminal workbench styled in Cyclorama Dawn with a split request composer, Pretty/Raw/Headers/Diagnostics response tabs, and a `Ctrl+K` fuzzy certificate and collection picker.

A saved request is sent as [`run`](#run) sends it: with its `{{variables}}` (the active environment's), its
sign-in, its certificate and its transport settings. One whose variables have no value is not sent. The
proxy, CA files, certificate and headers of a [configuration profile](27-Configuration.md) apply.

| Option | Default | What it does |
|---|---|---|
| `-X, --method <METHOD>` | `GET` | Initial HTTP method |
| `--cert <thumb\|subject>` | none | Initial client certificate from the Windows store |
| `--store <location>` | `CurrentUser` | Certificate store (`CurrentUser` or `LocalMachine`) |
| `--insecure` | off | Ignore server certificate errors |
| `--workspace <file>` | live state | Workspace JSON file to load collections and defaults from |
| `--once` | off | Render one plain snapshot frame and exit |

---

## guard

```
certapi guard [<url>...] [options]
```

Continuously monitors one or more mTLS/API endpoints for HTTP status availability, HDR-histogram latency SLOs, and TLS certificate expiry countdowns, optionally serving Prometheus `/metrics` and JSON `/health` plus posting webhook alerts on state transitions.

Every probe opens a new connection with a full TLS handshake, so it sees the certificate a new visitor gets, also after a renewal. The latency it reports includes the connection and the handshake. Redirects are followed, and the certificate that expires first on the way is the one reported. With an expected status of 300–399 the first answer is checked instead of where it leads.

Targets whose addresses differ only in what the output hides (the query) are told apart by a number after the name, in the order given: `… #2`.

The proxy, CA files and certificate of a [configuration profile](27-Configuration.md) apply.

| Option | Default | What it does |
|---|---|---|
| `--targets <file>` | none | JSON file containing an array of target configurations. One without `MaxLatencyMs` or `CertWarnDays` gets `--slo-ms` and `--cert-warn-days` |
| `--interval <seconds>` | `30` | Seconds between probe cycles |
| `--expected-status <code>` | `200` | Expected HTTP status code for positional URLs |
| `--slo-ms <ms>` | `2000` | Maximum allowed latency in milliseconds before SLO breach. A target that does not answer is given up, and is DOWN, after twice that time, but after 10 s at the least and 30 s at the most (or the limit itself, if that is longer), so it does not hold up the other targets |
| `--cert-warn-days <n>` | `30` | Warn when server TLS cert expires within N days |
| `--cert <thumb\|subject>` | none | Client certificate from the Windows store |
| `--store <location>` | `CurrentUser` | Certificate store (`CurrentUser` or `LocalMachine`) |
| `--insecure` | off | Ignore upstream server certificate errors |
| `--listen-port <n>` | none | Serve Prometheus `/metrics` and JSON `/health` on local port N |
| `--webhook <url>` | none | POST JSON alert payload on target health transitions. An alert that is not delivered is tried again the next cycle; stderr says when deliveries start to fail, with the reason, and when they work again |
| `--once` | off | Run one probe cycle and exit (`0` if all healthy, `1` otherwise) |
| `--prometheus` | off | Print Prometheus text exposition metrics to stdout (with `--once`) |
| `--json` | off | Print JSON summary to stdout (with `--once`) |

---

## twin

```
certapi twin [--openapi <file>] [--har <file>] [--cassette <file>] [options]
```

Synthesizes a stateful offline digital twin from an OpenAPI 3.x / Swagger 2.0 JSON specification, a HAR 1.2 recording, and/or a `.certsnap` time-travel cassette, supporting inferred CRUD collections, schema-aware response generation, HTTP/SSE/WebSocket cassette playback, latency replay, and deterministic chaos faults.

An item keeps the `id` it was sent with; the ids the twin makes are numbers unless the specification says `string`. Only programs on this machine are answered: a request for a host name that is not `localhost` or a loopback address gets a `421`, and one that a browser sends for a page of another site gets a `403`. Neither changes the stored items or is copied to `--diff`.

A route answers as the first `2xx` response of its specification says, or, without one, as `2XX` or `default` does. The body comes from the response's JSON schema (`application/json`, another JSON type, or `*/*`), or from its example when it has no schema.

| Option | Default | What it does |
|---|---|---|
| `--openapi <file>` | none | OpenAPI 3.x / Swagger 2.0 JSON specification file |
| `--har <file>` | none | HAR 1.2 recording file for response and latency replay. A request gets the recorded answer for its method, path and query (or for the path alone when no query matches), with the recorded headers; a repeated call gets its answers in recorded order and then stays at the last. A body that was recorded compressed is answered decoded, and a request that got no answer (status 0) is left out |
| `--cassette <file>` | none | Time-travel `.certsnap` cassette for HTTP, flushed SSE, and RFC 6455 WebSocket playback |
| `--port <n>` | `8899` | Local port to listen on (`0` picks a free port) |
| `--replay-latency` | off | Replay recorded HAR response latency timings |
| `--chaos-rate <0..1>` | `0.0` | Probability (`0.0`–`1.0`) of injecting a synthetic fault |
| `--chaos-status <code>` | `503` | HTTP status code for injected chaos faults |
| `--seed <n>` | random | Deterministic PRNG seed for reproducible chaos injection |
| `--diff <upstream-url>` | none | Compare live twin responses asynchronously against a real upstream URL and report structural drift |
| `--diff-out <file>` | none | Write JSON drift report on shutdown (requires `--diff`). A file that cannot be written is refused at the start and by `--check` (exit 3) |
| `--diff-ignore <path>` | none | JSON path to ignore when diffing against upstream (repeatable; requires `--diff`) |
| `--insecure` | off | Ignore upstream server certificate errors when using `--diff` |
| `--ca-file <path>` | none | Extra root CA file(s) for `--diff` upstream validation (repeatable) |
| `--cert <thumb\|subject>` | none | Client certificate for `--diff` mTLS upstream (plus `--cert-file`, `--cert-password`, `--key-file`, `--store`, `-E`) |
| `--check` | off | Load specs/HAR, print inferred summary, and exit |

A file that cannot be read, or that is of another kind than its option says, is refused at the start (exit 3).

---

## mitm

```
certapi mitm [options]
```

Runs a loopback explicit HTTP/HTTPS `CONNECT` intercepting proxy with dynamic per-host leaf certificate minting, automatic TLS `CertificateRequest` CA-hint client-certificate selection from the Windows store, wildcard host passthrough tunneling, optional reversible WinINET system proxy toggle, and direct HAR 1.2 / OpenAPI 3.1 / collection export.

Responses reach the client as they arrive, so event streams and downloads of any size work through the proxy. The recording keeps the first `--max-body` bytes of each response body that is text: JSON, XML or `text/*`. A picture or another body that is not text, and one in an encoding certapi does not read (zstd, say), is left out, and `response.content.comment` says so. The comment also says so when a response was larger than 32 MB, broke off, or was still arriving at the time of the export. WebSockets (`ws://` and `wss://`) pass in both directions; only their handshake is recorded.

The recording holds the last 10,000 exchanges. In a longer session the oldest make room, and a warning at the end says how many are missing from the exports.

A request body is recorded whole in `request.postData`, as text or, for binary data, as base64, so that [`certapi run`](#run) can send the recorded requests again. One over `--max-body` is left out with the reason in `request.postData.comment`, and `run` refuses to replay that request. Passwords and other credential fields in JSON, XML, form and multipart bodies are redacted unless `--include-secrets` is given, in a form that carries a file too. A compressed body (`gzip`, `deflate`, `br`) with such a field in it is recorded unpacked, without its `Content-Encoding`. One in an encoding certapi does not read cannot be searched and is left out with the reason, unless `--include-secrets` is given.

A site whose certificate is not trusted, such as one from an internal CA that Windows does not know, is answered with a `502` that says why, and the log has a line about it. `--insecure` accepts such certificates.

The folder of an `--export-har`, `--export-openapi` or `--export-collection` file is created if it is missing. A file that cannot be written is refused at the start, also with `--check` (exit `3`), and if an export still fails on shutdown the exit code is `1`.

| Option | Default | What it does |
|---|---|---|
| `--port <n>` | `8888` | Loopback listen port (`0` picks a free port) |
| `--ca-dir <path>` | ephemeral | PKI CA directory (auto-initialized if absent). The proxy sends its issuing CA with each certificate, and to do that Windows keeps a copy of that CA in your Intermediate Certification Authorities store (`Cert:\CurrentUser\CA`); it is not trusted for anything there, and you can delete it |
| `--export-ca <file>` | none | Export the active Root CA certificate PEM to `<file>` on startup |
| `--host <pattern>` | `*` | Host(s) to MITM-intercept: a name, `*.example.com`, or `*`; non-matching hosts tunnel transparently (repeatable) |
| `--cert <thumb\|subject>` | none | Pin a specific Windows store client certificate for upstream mTLS |
| `--cert-file <path>` | none | Pin a client certificate from a `.pfx`/`.p12`/`.pem` file |
| `--cert-password <pw>` | none | Password for `--cert-file` |
| `--store <location>` | `CurrentUser` | Certificate store (`CurrentUser` or `LocalMachine`) |
| `--no-auto-cert` | off | Disable automatic CA-hint client certificate matching |
| `--system-proxy` | off | Temporarily set Windows per-user WinINET proxy (restored on exit, also when the console window is closed; if `mitm` is killed, the next `certapi mitm` restores it) |
| `--insecure` | off | Accept untrusted upstream server certificates |
| `--include-secrets` | off | Retain Authorization, Cookie, query, and body secrets in exported files |
| `--max-body <bytes>` | `1048576` | Maximum bytes recorded of a response body, and the size up to which a request body is recorded; the client and the site always get the whole body |
| `--export-har <file>` | none | Export captured exchanges as HAR 1.2 JSON on shutdown |
| `--export-openapi <file>` | none | Export inferred OpenAPI 3.1.0 JSON on shutdown. An operation seen on another site than the first names its own server |
| `--export-collection <file>` | none | Export captured endpoints as a `certapi` collection JSON on shutdown, with a folder for each site when there are several |
| `--check` | off | Validate configuration and certificate resolution without binding a port |

---

## map

```
certapi map <url> [options]
```

Crawls an authenticated portal within its same-origin boundary, extracts REST, GraphQL, WebSocket, and SignalR endpoints from HTML forms/links and JavaScript bundles, probes read-only `GET` endpoints to infer OpenAPI 3.1 JSON Schemas and CORS posture, and outputs OpenAPI 3.1, runnable `certapi` collections, and Markdown/Obsidian docs. Relative addresses are resolved against a page's `<base href>`, as in a browser.

| Option | Default | What it does |
|---|---|---|
| `--cert <thumb\|subject>` | none | Client certificate from the Windows store |
| `--cert-file <path>` | none | Client certificate from a `.pfx`/`.p12`/`.pem` file |
| `--cert-password <pw>` | none | Password for `--cert-file` |
| `--store <location>` | `CurrentUser` | Certificate store (`CurrentUser` or `LocalMachine`) |
| `--token <bearer>` | none | Bearer token attached to crawl and probe requests |
| `-H, --header <k: v>` | none | Extra HTTP header (repeatable) |
| `--depth <n>` | `2` | Maximum same-origin crawl depth (`0`–`5`) |
| `--max-pages <n>` | `25` | Maximum pages to visit (`1`–`200`) |
| `--exclude <pattern>` | none | Skip paths containing `<pattern>` during crawl and GET probing (repeatable) |
| `--no-probe` | off | Static HTML/JS extraction only; skip live GET probing |
| `--insecure` | off | Accept untrusted server certificates |
| `--openapi <file>` | none | Write inferred OpenAPI 3.1.0 JSON specification |
| `--collection <file>` | none | Write runnable `certapi` collection JSON with baseline assertions |
| `--docs <file>` | none | Write Obsidian/Markdown API inventory and Mermaid diagram |
| `--json` | off | Print machine-readable `PortalMapResult` JSON. `sampleResponseBodies` holds up to 8 answers of each endpoint, with passwords, tokens and other credential fields redacted |

A part of a path that a script fills in, such as `/users/${id}`, becomes a `{{variable}}` in the
collection. The command names these variables; give them values with `certapi run --var id=<value>` or an
environment.

The proxy, CA files, certificate and headers of a [configuration profile](27-Configuration.md) apply.

Exit 1, with no file written, when the start page cannot be fetched (no connection, a refused
certificate, a status of 400 or above, a redirect to another site) and nothing was found. Any other page that cannot be fetched is
named in a warning.

---

## trace

```
certapi trace [options]
```

Streams Windows ETW kernel `Schannel`, `Microsoft-Windows-Schannel-Events`, and .NET `System.Net.Security` TLS handshake events across processes without configuring a proxy or modifying certificates. Live capture requires an elevated prompt or membership in the Windows `Performance Log Users` group; `--replay-events` replays recorded JSONL traces offline with no special privileges.

| Option | Default | What it does |
|---|---|---|
| `--pid <n>` | all | Filter events to a single Process ID |
| `--process <name>` | all | Filter events by process name substring (case-insensitive) |
| `--host <substr>` | all | Filter events by target hostname or message substring |
| `--duration <seconds>` | until Ctrl+C | Stop live capture automatically after `<seconds>` seconds |
| `--errors-only` | off | Show only warnings, alerts, and TLS/handshake failures |
| `--capi2` | off | Also subscribe to `Microsoft-Windows-CAPI2` certificate/chain events |
| `--replay-events <file>` | none | Replay recorded JSONL `TlsTraceEvent` lines offline |
| `--out <file.jsonl>` | none | Write matched events as newline-delimited JSON (JSONL). An earlier capture in the file is kept until there is something to put in its place. Exits 1 when an event could not be written |
| `--json` | off | Print a single structured JSON summary + events envelope |

---

## batch

```
certapi batch [file|-] [options]
```

Streams a list of plain URLs, `METHOD URL` lines, or NDJSON request objects through one warm process with shared pooled HTTP/1.1 & multiplexed HTTP/2 connections and a single Windows certificate lookup, eliminating per-request process-launch overhead for scripted bursts.

Accepts the [certificate](#certificate-options), [transport](#transport-options), and [global](#global-options) option blocks.

| Option | Default | What it does |
|---|---|---|
| `-c`, `--concurrency <n>` | `16` | Parallel workers (`1`..`256`) |
| `-H`, `--header "k: v"` | none | Default header added to every request (repeatable; item headers win) |
| `--bearer <token>` | none | Default `Authorization: Bearer` header for every request |
| `--json`, `--ndjson` | off | Emit one NDJSON result object per completed request |
| `--ordered` | off | Emit results in input line order using a bounded reorder window |
| `--fail-fast` | off | Stop scheduling new requests after the first error or non-2xx/3xx status. Those already sent finish and are reported |
| `--max-body <bytes>` | `0` | Capture up to N response body bytes into `bodyPreview` (`0` drains with zero allocation; max `4194304`) |
| `--stats` | off | Print summary totals, RPS, and p50/p90/p99 latency to stderr |
| `--include-secrets` | off | Keep query-string secrets and credentials in emitted URLs instead of redacting |
| `--timeout <seconds>` | `100` | Per-request timeout |
| `--workspace <file>` | live state | Read pinned server certificates from a workspace file |
| `--cassette <file>` | none | Record the exchanges into a redacted `.certsnap` time-travel cassette: whole bodies whatever `--max-body` says, added to a cassette that exists, and written when the batch ends — also one stopped by `--fail-fast`, a malformed line or Ctrl+C. Responses past the 64 MiB a cassette can hold are named on stderr and make the exit code 3 |

A request object takes `id`, `method`, `url`, `headers`, `body` and `contentType`; any other name is
ignored with a warning. Without a `method` it is a `GET`, or a `POST` when it has a `body`. However a
batch ends, every request it sent has a result: a malformed line stops it with exit 3 after those in
flight are reported, and Ctrl+C reports each one it cut off as cancelled, which the server may have
handled.

---

## cassette

```
certapi cassette record <file.certsnap> (--from-har <har> | --url <url>...) [options]
certapi cassette inspect <file.certsnap> [--entry <n>] [--include-secrets] [--json]
certapi cassette replay <file.certsnap> [--entry <n>] [--base-url <url>] [--diff] [--fail-on-diff] [--json]
certapi cassette diff <left.certsnap> <right.certsnap> [--json] [--html-report <file>]
certapi cassette export-har <file.certsnap> -o <out.har> [--include-secrets]
```

Record, inspect, replay, diff, and export self-contained `.certsnap` time-travel session cassettes (plain JSON or GZip-compressed with a 64 MiB streaming decompression cap). Credentials across URLs, headers, request/response bodies, and SSE/WebSocket frames are redacted by default unless `--include-secrets` is passed explicitly.

Accepts the [certificate](#certificate-options), [transport](#transport-options), and [global](#global-options) option blocks.

| Option | Default | What it does |
|---|---|---|
| `--from-har <file>` | none | Import a HAR 1.2 archive into a `.certsnap` cassette (`record`) |
| `--url <url>` | none | Target URL to fetch and record into the cassette (`record`; repeatable) |
| `-X`, `--method <m>` | `GET` | HTTP method when recording `--url` targets |
| `-H`, `--header "k: v"` | none | Request header for `record` or `replay` (repeatable) |
| `-d`, `--data <body>` | none | Request body when recording `--url` targets |
| `--content-type <ct>` | `application/json` | `Content-Type` header for `-d` bodies |
| `--include-secrets` | off | Keep credentials unredacted when recording, inspecting, or exporting (warns on stderr) |
| `--no-compress` | off | Write plain indented JSON instead of GZip-compressed `.certsnap` |
| `--entry <n>` | all | Zero-based entry index to `inspect` or `replay` |
| `--base-url <url>` | recorded | Rewrite recorded URL scheme and authority onto this base URL during `replay` |
| `--diff` | off | Compare live `replay` responses against the recorded golden master |
| `--fail-on-diff` | off | Exit `1` when `--diff` finds drift during `replay` |
| `--html-report <file>` | none | Write a self-contained offline Cyclorama Dawn HTML5 diff report (`diff` only; refused elsewhere) |
| `-o`, `--output <file>` | required | Output HAR 1.2 file path for `export-har` |
| `--timeout <seconds>` | `100` | Per-request timeout for `record` / `replay` |
| `--workspace <path>` | live state | Read pinned server certificates from a workspace file or folder |
| `--insecure` | off | Ignore server certificate errors |
| `--json` | off | Print machine-readable JSON output |

`record` with several `--url` keeps what it has recorded when a request fails, and exits 1. Ctrl+C ends a
`replay`: the entries it did not reach are counted on stderr, not compared, and the exit code is 1.

`replay` sends the recorded requests in order. When a recorded answer is a redirect, the server's own
redirect is compared with it and not followed; `-L` follows anyway. An entry that is not `http(s)`,
such as a `data:` address in a browser's HAR, is named on stderr and left out.

`diff` compares each exchange with the one that has the same method, path and query in the other
cassette, the first with the first and the second with the second. The host does not count, so a
recording of staging can be compared with one of production. An exchange that only one cassette has is
listed as added or missing and makes the exit code `1`. In `--json`, `addedCount` and `missingCount`
count them, and `index` and `rightIndex` are an exchange's places in the two cassettes.

In `--safe-mode`, mutating `record --url` and `replay` requests are refused (exit `2`).

---

## diff-env

```
certapi diff-env [<Collection[/Folder]>] --left <env> --right <env> [options]
certapi diff-env --openapi <spec.json> --left-url <url> --right-url <url> [options]
certapi diff-env --paths <p1,p2,...> --left-url <url> --right-url <url> [options]
```

Cross-environment API contract drift and regression radar. Compares a workspace collection, OpenAPI 3.x / Swagger 2.0 JSON specification, or explicit path list across a Left baseline environment and a Right candidate environment. Non-idempotent methods (`POST`/`PUT`/`PATCH`/`DELETE`) and `TRACE`, whose answer is the request itself, are skipped by default unless `--include-mutations` is passed (always refused under `--safe-mode`). All outputs redact URL, header, and body secrets.

A path parameter of the document, `{id}`, gets the value of the variable `id` on each side, then the document's example, then `1`. The same goes for a `{{id}}` without a value in the path of a saved `GET` or `HEAD`, which is what `import openapi` makes of it.

Accepts the [certificate](#certificate-options), [transport](#transport-options), and [global](#global-options) option blocks.

| Option | Default | What it does |
|---|---|---|
| `--workspace <file\|dir>` | live state | Load collections and environments from a workspace file or folder |
| `--collection <path>` | all | Narrow workspace comparison to one collection or folder path |
| `--openapi <file>` | none | Compare operations from an OpenAPI 3.x / Swagger 2.0 JSON spec and validate Right responses against response schemas (`$ref` supported, also for a whole path). Paths whose `$ref` is not in the document, and methods certapi does not know, are named in a warning |
| `--paths <p1,p2,...>` | none | Comma-separated paths or `METHOD /path` specs (repeatable) |
| `--path <spec>` | none | Single path or `METHOD /path` spec (repeatable) |
| `--left <env>` | none | Workspace environment name for the Left baseline side |
| `--right <env>` | none | Workspace environment name for the Right candidate side |
| `--left-url <url>` | none | Base URL for the Left baseline side |
| `--right-url <url>` | none | Base URL for the Right candidate side |
| `--var <k=v>` | none | Variable override applied to both sides (repeatable) |
| `--left-cert <q>` | shared `--cert` | Windows-store client certificate for Left |
| `--right-cert <q>` | shared `--cert` | Windows-store client certificate for Right |
| `--left-cert-file <path>` | shared `--cert-file` | Client certificate file (`.pfx`/`.p12`/`.pem`) for Left |
| `--right-cert-file <path>` | shared `--cert-file` | Client certificate file (`.pfx`/`.p12`/`.pem`) for Right |
| `--left-cert-password <pw>` | none | Password for `--left-cert-file` |
| `--right-cert-password <pw>` | none | Password for `--right-cert-file` |
| `--left-key-file <path>` | none | Separate PEM private key file for `--left-cert-file` |
| `--right-key-file <path>` | none | Separate PEM private key file for `--right-cert-file` |
| `--left-ca-file <pem>` | shared `--ca-file` | Extra trusted root CA PEM/DER file for Left (repeatable) |
| `--right-ca-file <pem>` | shared `--ca-file` | Extra trusted root CA PEM/DER file for Right (repeatable) |
| `--left-insecure` | off | Ignore server certificate errors on Left |
| `--right-insecure` | off | Ignore server certificate errors on Right |
| `--include-mutations` | off | Also send `POST`/`PUT`/`PATCH`/`DELETE` and `TRACE` operations (refused under `--safe-mode`, exit `2`) |
| `--origin <origin>` | none | Send `Origin` header and flag dropped/mismatched `Access-Control-Allow-Origin` as Breaking |
| `-H`, `--header "k: v"` | none | Extra request header applied to both sides (repeatable) |
| `--ignore-path <path>` | none | JSON path to ignore in response diffs (repeatable; trailing `*` supported) |
| `--ignore-header <name>` | volatile defaults | Extra response header to ignore (repeatable) |
| `--samples <n>` | `1` | Requests per operation per side (`1`..`50`; `>= 3` enables HDR p99 latency regression checks) |
| `--max-latency-ratio <x>` | `2.0` | p99 latency regression threshold ratio when `--samples >= 3` |
| `--concurrency <n>` | `4` | Maximum concurrent operations (`1`..`32`) |
| `--timeout <seconds>` | `100` | Per-request timeout |
| `--fail-on <level>` | `breaking` | Exit `1` threshold: `breaking`, `warning`, or `any` |
| `--json` | off | Emit machine-readable JSON drift report to stdout |
| `--junit <file>` | none | Write redacted JUnit XML report |
| `--github-annotations` | off | Emit redacted GitHub Actions workflow annotations (`::error`, `::warning`, `::notice`) |
| `--html-report <file>` | none | Write self-contained Cyclorama Dawn HTML5 drift report |
| `--insecure` | off | Ignore server certificate errors on both sides |

---

## graphql

```
certapi graphql introspect <url> [--sdl] [--out <file>] [--json] [options]
certapi graphql query <url> <query|@file|@-> [--variables <json|@file>] [--operation <name>] [--select <path>] [--json] [options]
certapi graphql subscribe <url> <subscription|@file|@-> [--variables <json|@file>] [--operation <name>] [--protocol ws|sse] [--max-events <n>] [--timeout <s>] [--json] [options]
```

First-class GraphQL client over mutual TLS. `introspect` runs standard `__schema` introspection and prints a summary or GraphQL SDL; `query` executes queries/mutations with variables, explicit operation names, and `--select` JSON path extraction; `subscribe` streams live subscriptions over RFC `graphql-transport-ws` (`connection_init`, `connection_ack`, `ping`/`pong`, `subscribe`, `next`, `error`, `complete`) or GraphQL-over-SSE. Over SSE, `subscribe` follows a redirect only on the same origin (or from http to https on the same host), because the headers and the client certificate would go with it; over a WebSocket it follows none. Under `--safe-mode`, `introspect` and read-only `query` operations are permitted while mutations and subscriptions exit `2`. The exit code is `1` when the request fails, when the answer carries GraphQL errors, and when it is not a GraphQL response at all (a login page). With `--select`, the errors go to stderr beside the selected value, and a path that the answer does not have exits `1` too.

Accepts the [certificate](#certificate-options), [transport](#transport-options), and [global](#global-options) option blocks.

| Option | Default | What it does |
|---|---|---|
| `--sdl` | off | Render introspection schema as GraphQL SDL (`introspect`) |
| `--out <file>` | stdout | Write introspection SDL or JSON output to file (`introspect`) |
| `--variables <json\|@file>` | none | JSON object of GraphQL variables (inline or `@file`) |
| `--operation <name>` | none | Explicit `operationName` when document contains multiple operations |
| `--select <path>` | full response | Extract a dot/bracket JSON path (e.g. `data.me.name`) from the query response |
| `--protocol <ws\|sse>` | auto (`ws` for `ws(s)://`, `sse` for `http(s)://`) | Subscription transport protocol |
| `--max-events <n>` | unlimited | Stop subscription after receiving `N` `next` events |
| `--timeout <seconds>` | `100` | Request or subscription timeout |
| `-H`, `--header "k: v"` | none | Custom request header (repeatable) |
| `--bearer <token>` | none | Shorthand for `-H "Authorization: Bearer <token>"` |
| `--workspace <file\|dir>` | live state | Read pinned server certificates from a workspace file or folder |
| `--insecure` | off | Ignore server certificate errors |
| `--json` | off | Emit raw JSON (`query`/`introspect`) or NDJSON events (`subscribe`) |

---

## wiki

```
certapi wiki list [--json]
certapi wiki read <slug> [--json]
certapi wiki search <query> [--limit <n>] [--json]
certapi wiki export <dir> [--obsidian] [--overwrite] [--json]
```

Browse, search, and export the offline handbook chapters embedded inside `certapi` with zero network access. `list` shows every embedded chapter; `read <slug>` accepts a full slug (`20-MCP-Server`), filename, `index`, or leading chapter number (`20`); `search` runs offline full-text ranking; and `export <dir>` writes UTF-8 Markdown files cleanly (refusing to overwrite existing files unless `--overwrite` is given).

| Option | Default | What it does |
|---|---|---|
| `--limit <n>` | `10` | Maximum search hits to return (`1`..`25`, for `search`) |
| `--obsidian` | off | Format exported chapters for Obsidian vaults with YAML frontmatter, `[[wikilink]]` cross-links, and `00-MOC-Certapi-Handbook.md` (for `export`) |
| `--overwrite` | off | Allow `export` to replace existing chapter files in `<dir>` |
| `--json` | off | Emit structured JSON output |
