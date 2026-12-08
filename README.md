# certapi

mTLS API client for the Windows certificate store

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/seal-dark.svg">
  <img alt="certapi's seal: six engraved rings for the stages certapi doctor checks, url, proxy, dns, tcp, tls and http, each with its time from the run, around 200 OK. Beside it: client.badssl.com accepts certificates from BadSSL Client Root Certificate Authority, certapi presented BadSSL Client Certificate, and the server answered 200 OK. Then the same URL without a certificate: the tls ring stays plain and the server answers 400 Bad Request." src="docs/assets/seal-light.svg" width="100%">
</picture>

A real `certapi doctor` run against [client.badssl.com](https://client.badssl.com/), a public test server that asks for a client certificate, then the same URL without one. One ring per stage, outside in. The [transcripts](docs/art/) are as certapi printed them; [`make-seal.py`](docs/art/make-seal.py) draws the picture from them.

```powershell
mkdir "$env:LOCALAPPDATA\certapi" -Force; cd "$env:LOCALAPPDATA\certapi"
curl.exe -LO https://github.com/Real-Fruit-Snacks/certapi/releases/latest/download/certapi.exe
curl.exe -LO https://github.com/Real-Fruit-Snacks/certapi/releases/latest/download/ApiTester.App.exe
```

That's `certapi.exe` (command line) and `ApiTester.App.exe` (desktop) from the [latest release](https://github.com/Real-Fruit-Snacks/certapi/releases/latest). Both are self-contained: no installer, no admin rights. Add the folder to your `PATH` to run `certapi` from any prompt. `certapi update` later replaces both with the newest release (in the app: Help › About › Check for updates), each file checked against the SHA-256 GitHub publishes for it.

With [Scoop](https://scoop.sh) instead: `scoop install https://github.com/Real-Fruit-Snacks/certapi/releases/latest/download/certapi.json` (then `scoop update certapi`).

Offline, copy the two exes (and `msquic.dll`, for `--http3`) across: they need no network and no .NET install. To build certapi offline, each release also has `certapi-<version>-dev-windows-x64.zip`, the source with every package it needs; [Developing offline](CONTRIBUTING.md#developing-offline) has the steps.

Some internal endpoints don't take a password. They ask the browser to choose a certificate and complete a mutual-TLS handshake, and most API clients want that certificate and its private key as files on disk, which enterprise and smart-card certificates deliberately don't allow. certapi picks the certificate from your Windows certificate store — the Personal store, `CurrentUser\My`, or the machine's `LocalMachine\My` — and lets Windows sign the handshake, so the key never leaves the store and never has to be exportable. A `.pfx` or `.pem` file works too. With no certificate selected it is an ordinary HTTP client. I wrote it for my own internal APIs; it assumes Windows 10/11 and nothing else.

Site: [real-fruit-snacks.github.io/certapi](https://real-fruit-snacks.github.io/certapi/) · Handbook: [`wiki/`](wiki/README.md) · [Changelog](CHANGELOG.md) · [Issues](https://github.com/Real-Fruit-Snacks/certapi/issues)

## What it prints

The same request without and with a certificate. The status line goes to stderr, the body to stdout:

```text
PS> certapi send https://client.badssl.com/
400 Bad Request · 262 B · 680 ms · TLS 1.2
PS> certapi send https://client.badssl.com/ --cert-file badssl.com-client.p12 --cert-password badssl.com
200 OK · 687 B · 777 ms · TLS 1.2 · client cert presented
```

When a server turns you away, `certapi doctor` connects one stage at a time and, at the TLS stage, reads which authorities the server takes client certificates from and checks every certificate in your store against them. From the run in the picture ([all of it](docs/art/doctor-with-cert.txt)):

```text
  [ok  ] tls      handshake succeeded (Tls12)  (397 ms)
           client certificate presented: CN=BadSSL Client Certificate, O=BadSSL, L=San Francisco, S=California, C=US
           the server accepts client certificates from 1 authority/authorities:
             CN=BadSSL Client Root Certificate Authority, O=BadSSL, L=San Francisco, S=California, C=US
           NONE of your 5 certificate(s) are issued by any of those authorities
           the certificate you chose IS issued by one of them
  [ok  ] http     HTTP/1.1 200 OK  (88 ms)
```

The test certificate is the one BadSSL publishes, from a file. With `--cert "CN=…"` the certificate comes from the store and Windows signs with its key. Run on Windows 11 with certapi 1.96.1, 5 November 2026.

## What's in it

Two front ends over one engine (`ApiTester.Core`). The desktop app covers everything below with a window; `certapi` covers it from a script.

| Command | Does |
|---|---|
| `certapi send <url>` | Sends one request with a store certificate; `--capture`, `--cookie-jar`, `--diff`, `--har`, `--trace`, `--wire`, `--retry`, and curl's `-b`, `-w`, `-C`, `--data-urlencode`, `--connect-to`, `--unix-socket`, `--pinnedpubkey` |
| `certapi call <spec> <operationId>` | Calls an OpenAPI operation by name and checks the answer against the spec |
| `certapi run <name\|path\|.har>` | Runs saved requests, a collection, a chain or a HAR as a pass/fail suite with exit codes |
| `certapi doctor <url>` | Connects stage by stage and names the stage that broke, with the CAs the server accepts |
| `certapi cors <url> --origin <o>` | Would a browser on that origin allow this request? Preflight, redirects, cookies, CORP/Timing-Allow-Origin, rules and verdict; `--audit` grades a loose policy (WebSockets too), `--diff` compares two endpoints, `--from-har` / `--from-openapi` check a whole page or spec, `--suggest` prints the server fix |
| `certapi tls <host[:port]>` | Handshakes with any TLS service (STARTTLS too) and shows the chain and which CAs it asks a client certificate from |
| `certapi serve` | Local mTLS gateway for apps that can't do client certificates, in front of one site or many: named sites, a certificate and settings per site, one origin each with `--vhost`, `--browser` for SSO flows, and native HTTP/2 + gRPC trailer preservation via `--h2-listener` |
| `certapi daemon` | Background warm mTLS connection & certificate daemon over Windows named pipes for fast repeated CLI invocations |
| `certapi pki` | Zero-dependency local enterprise PKI lab: Root CA → Intermediate CA → Leaf issuance, instant RFC 5280 CRL revocation, live signed RFC 6960 OCSP responder, RFC 7030 PKCS#7 EST `cacerts`, and ACME endpoints |
| `certapi audit <url>` | Active & passive API/mTLS security scanner (TLS downgrade, expiry, HSTS, TRACE, CORS reflection, JWT forgery, BOLA/IDOR identity swap) outputting human reports, JSON, and GitHub **SARIF 2.1.0** |
| `certapi tui [<url>]` | Full-screen interactive VT100 terminal workbench (Cyclorama Dawn ANSI) with split composer, Pretty/Raw/Headers/Diagnostics tabs, and `Ctrl+K` fuzzy cert/collection picker |
| `certapi guard <url>` | Continuous mTLS & API posture monitor exposing Prometheus 0.0.4 `/metrics`, `/health`, and webhook alerts on availability, HDR latency SLO, or certificate expiry breaches |
| `certapi twin` | Stateful offline digital twin synthesized from OpenAPI 3.x and/or HAR 1.2 recordings with inferred CRUD stores, schema synthesis, latency replay, and deterministic chaos faults |
| `certapi mitm` | Transparent explicit HTTP/HTTPS `CONNECT` mTLS interceptor with dynamic per-host leaf certs, live TLS CA-hint client-cert matching, optional reversible WinINET system proxy toggle, and HAR/OpenAPI/collection export |
| `certapi map <url>` | Autonomous legacy-portal reverse engineer crawling same-origin HTML/JS (`fetch`, `axios`, XHR, GraphQL, WebSocket, SignalR) into OpenAPI 3.1 specs, runnable `certapi` collections, and Obsidian Markdown docs |
| `certapi mock` | Standing test server over HTTP, HTTPS or mTLS, or a replay of a captured HAR; `--cors` gives it a real CORS policy, per route if you like, or a deliberately broken one |
| `certapi grpc list\|call` | gRPC behind mutual TLS, via server reflection or `--protoset`; gRPC-Web with `--grpc-web` |
| `certapi token` | OAuth 2.0 client-credentials, password, refresh, device code, auth-code + PKCE; the certificate as the client credential (`private_key_jwt`, `tls_client_auth`) |
| `certapi ws` / `certapi sse` | WebSocket and Server-Sent Events through the same certificate |
| `certapi signalr` / `certapi mqtt` | A SignalR hub (invoke, stream, listen) and an MQTT broker (`mqtts://`, `wss://`) with the certificate |
| `certapi browse <url>` | Renders a certificate-protected page in WebView2: screenshot, PDF, DOM, a script's result |
| `certapi crawl <url>` | Walks a site's links with the certificate: broken links, or an offline mirror |
| `certapi fuzz <url>` | Probes a wordlist to map an undocumented API |
| `certapi bench <url>` | Fixed-memory `HdrHistogram` p50/p90/p99 latency over pooled connections, plus a zero-allocation `--raw-engine` HTTP/1.1 mode |
| `certapi import` / `certapi export` | cURL, Postman, Insomnia, Bruno, OpenAPI, WSDL, `.http`, HAR, workspaces, code snippets (`export code`), markdown notes |
| `certapi mcp` | Model Context Protocol server for an AI agent, behind a host allowlist |

Also: `curl`, `certs` (including `--providers` for Windows Store CNG/CAPI, PKCS#11 / YubiKey / OpenSC / SoftHSM2, macOS Keychain, and TPM 2.0 probing), `trust`, `proxy`, `connections`, `config`, `selftest`, `update`, and `completion` for PowerShell, Bash and Zsh tab completion. Building with `-p:CertapiAot=true` or `scripts/package-release.ps1` produces a ~18 MiB Native AOT binary (all commands except `browse`) with multi-call `certapi-*` `.cmd` shims (`certapi-mitm`, `certapi-daemon`, `certapi-serve`, `certapi-pki`, `certapi-tui`, …). `certapi <command> --help` lists every flag, curl habits (`-k`, `-i`, `-u`, `send -d @file`, …) work, and a mistyped flag names the one you meant; the [CLI reference](wiki/21-CLI-Reference.md) has them on one page.

```powershell
certapi send https://internal.corp/api/orders --cert "CN=matt"
certapi send https://internal.corp/auth --capture token=access_token --workspace team.json
certapi run "internal api" --env Prod --json
certapi doctor https://internal.corp/api/orders --cert "CN=matt"
certapi serve https://internal.corp --port 8819 --cert "CN=matt" --browser
certapi serve https://grpc.internal.corp --port 8820 --cert "CN=matt" --tls --h2-listener
certapi daemon start; certapi send https://internal.corp/health --cert "CN=matt" --warm
certapi pki init --dir ./pki; certapi pki issue --dir ./pki --cn api.local --client-auth
certapi audit https://api.internal.corp/me --cert "CN=matt" --token "$env:API_JWT" --probe-jwt --sarif report.sarif --fail-on high
certapi mitm --port 8888 --export-ca mitm-ca.pem --host "*.corp.local" --export-har session.har
certapi map https://portal.internal.corp/ --cert "CN=matt" --openapi api.json --collection suite.json --docs map.md
certapi guard https://api.internal.corp/health --listen-port 9108 --slo-ms 250
certapi twin --openapi api.json --har session.har --port 8899 --chaos-rate 0.05
certapi tui https://api.internal.corp/health --cert "CN=matt"
certapi bench https://api.internal.corp/health -n 5000 -c 32 --raw-engine --histogram
certapi certs --providers
certapi --version
```

Body goes to stdout, diagnostics to stderr. Exit codes: 0 success · 1 failure · 2 usage · 3 data.

## Tested on

- Windows 11 23H2 · .NET 10 SDK 10.0.404 or later
- Windows Server 2022 · headless `certapi` only
- GitHub Actions `windows-latest` on every push: build with warnings as errors, then `dotnet test`
- *Not* tested: Windows 10 before 22H2, ARM64 Windows. Probably works, no promises.

## Known issues

- The Rendered view and `certapi browse` need the Edge WebView2 runtime (included in the standard self-contained build; omitted in the Native AOT build compiled with `-p:CertapiAot=true`). Windows 10 and 11 ship WebView2; without it that one tab (or command) says so and everything else works.
- `grpc --grpc-web` carries unary and server-streaming calls only (gRPC-Web cannot stream requests) and needs `--protoset`.
- `certapi mqtt` does QoS 0 and 1, not 2; `certapi signalr` speaks the JSON hub protocol over WebSockets only.
- `serve --h2-listener` proxies HTTP/2 and gRPC (with trailer preservation) directly on loopback without HTTP.sys; browser/CORS/vhost/record rewriting applies to the HTTP/1.1 listener.
- `--protoset` needs a descriptor set you already have. certapi does not compile `.proto` files.
- `--http3` is Windows 11 / Server 2022 and direct connections only, and needs the release's `msquic.dll` beside the exe (`certapi update` and Scoop install it).
- Through a proxy, the TLS version, cipher and certificate-presented details are not visible. `--no-proxy` brings them back.
- Over the plaintext gateway, `__Host-`/`__Secure-` cookies cannot work; `serve --tls` is the fix.
- `serve --rewrite-body` rewrites a page's absolute URLs only when they are in a body it can read: UTF-8 text up to 32 MB. URLs a script builds at run time from pieces are out of its reach; `--vhost` gives each upstream its own origin and needs no rewriting.
- `serve --windows-auth` answers the upstream's challenge, not the proxy's; a proxy that wants Negotiate is handled by the transport as before.
- `certapi doctor` cannot probe through a SOCKS proxy; `send --debug --trace` can.
- A proxy that itself requires a client certificate (mTLS to the proxy) is not supported; .NET's HTTP stack cannot present one to a proxy.
- `--pac` and `--cert-pin` are Windows-only (WinHTTP, CNG).
- `--sni` works on direct connections only; through a proxy it is refused.

## Configuration

Nothing is required. Optional:

- `certapi.config.json`, found by walking up from the working directory, or named with `--config` or `CERTAPI_CONFIG`, or at `%APPDATA%\certapi\config.json`. Profiles hold certificate, proxy, bypass list, `caFile`, `tlsMin`, `connectTimeout`, revocation, retries, timeout, workspace, standing headers (added to every `send` and `run` request) and a whole `serve` gateway; `--profile corp` selects one, a typed flag wins (a switch a profile turns on stays on), `--no-config` ignores all of it. Any value may be `${env:NAME}`. `certapi config show` prints the profile in effect with secrets masked.
- Networks: the system proxy (WPAD/PAC) is the default; `HTTPS_PROXY`/`NO_PROXY` are honoured (`--no-env-proxy` ignores them); `--proxy` (http or socks), `--pac <url|file>`, `--no-proxy`, `--noproxy <list>` override per run; `--offline` touches nothing but the request; `-4`/`-6` pick an address family. A TLS-intercepting proxy's private root goes in `--ca-file`, not `--insecure`. A pin can name the leaf, the issuer (`trust add --ca`) or the public key (`--spki`).
- Certificates: `--cert` by subject or thumbprint, narrowed by `--cert-issuer`/`--cert-serial`; `--cert-file` for PEM/PFX (it says which intermediates the store lacks); `--cert-pin` or `CERTAPI_CERT_PIN` for a smart card or HSM in a headless job.
- Gateway: `serve` fronts named sites (`--upstream api=https://api.corp` is at `/api/`), sites with their own certificate, trust, Windows auth and headers (`--routes <file>` or a profile's `serve.sites`), one origin per site (`--vhost`: `api.gw.localhost`), and any allowed host (`--allow`). It prints a table of what it built at start, and `--check` prints it without starting. It completes multi-step logins (`--browser`, `--cookie-jar [<file>]`, `--auto-token`, `--windows-auth`) and can be shared on a LAN (`--listen` + `--token`). List-valued flags (`--upstream`, `--allow`, `--routes`, `--noproxy`, `-H`, …) repeat and add up.
- `{{env:NAME}}` in a request reads the process environment, so a CI credential is never stored.
- State lives in `%APPDATA%\CertApiTester\state.json` (atomic temp-file saves; `WorkspaceWal` provides an additional binary CWAL crash-safe journaling engine in `ApiTester.Core`). Secrets in it (tokens, cookies, passwords, secret variables, stored bodies) are DPAPI-encrypted for the Windows user. `certapi export workspace` strips them by default.

Build from source: `dotnet build -c Release -warnaserror` · `dotnet test -c Release --filter "Category!=StoreRoundTrip"` · `dotnet publish src/ApiTester.Cli -c Release -r win-x64 -p:CertapiAot=true -o publish` (Native AOT, ~18 MiB, omits `browse`) or `.\scripts\package-release.ps1` (AOT + R2R + Desktop + `.cmd` multi-call shims + `SHA256SUMS.txt` + Scoop `certapi.json`). Windows only; the desktop app is WPF (see `certapi tui` for a zero-WPF terminal workbench).

## License

MIT
