# certapi Quick Reference, Configuration & Known Issues

Install alternatives, sample CLI output, command overview, configuration summary, tested environments, known issues, and build commands for `certapi`. For the complete 28-chapter handbook and every CLI option see [`wiki/README.md`](../wiki/README.md) and [`wiki/21-CLI-Reference.md`](../wiki/21-CLI-Reference.md).

## Install Options

- **Direct release binaries:** Download `certapi.exe` (CLI) and `ApiTester.App.exe` (WPF desktop app) from the [latest release](https://github.com/Real-Fruit-Snacks/certapi/releases/latest). Both are self-contained with no installer and no admin rights. Add the folder to `PATH` to run `certapi` from any prompt; `certapi update` replaces both after verifying GitHub's published SHA-256.
- **Scoop:** `scoop install https://github.com/Real-Fruit-Snacks/certapi/releases/latest/download/certapi.json` (then `scoop update certapi`).
- **Offline:** Copy both executables (plus `msquic.dll` for `--http3`) across — zero network or `.NET` install required. To build offline, use `certapi-<version>-dev-windows-x64.zip` from the release ([Developing offline](../CONTRIBUTING.md#developing-offline)).

## What It Prints

The same request without and with a certificate (status line to stderr, body to stdout):

```text
PS> certapi send https://client.badssl.com/
400 Bad Request · 262 B · 680 ms · TLS 1.2
PS> certapi send https://client.badssl.com/ --cert-file badssl.com-client.p12 --cert-password badssl.com
200 OK · 687 B · 777 ms · TLS 1.2 · client cert presented
```

When a server turns you away, `certapi doctor` connects one stage at a time and, at the TLS stage, reads which authorities the server takes client certificates from and checks every certificate in your store against them ([full transcript](art/doctor-with-cert.txt); cover rendered by [`make-seal.py`](art/make-seal.py)):

```text
  [ok  ] tls      handshake succeeded (Tls12)  (397 ms)
           client certificate presented: CN=BadSSL Client Certificate, O=BadSSL, L=San Francisco, S=California, C=US
           the server accepts client certificates from 1 authority/authorities:
             CN=BadSSL Client Root Certificate Authority, O=BadSSL, L=San Francisco, S=California, C=US
           NONE of your 5 certificate(s) are issued by any of those authorities
           the certificate you chose IS issued by one of them
  [ok  ] http     HTTP/1.1 200 OK  (88 ms)
```

## Commands Overview

Three front ends over one engine (`ApiTester.Core`). The WPF desktop app (`ApiTester.App.exe`) and embedded web workbench (`certapi ui`) cover interactive workflows; `certapi` ships **41 commands** in the standard self-contained R2R build (including `browse`) and **40 commands** in the Native AOT build (`-p:CertapiAot=true`, `19.9 MiB`, omitting WebView2 `browse`).

| Command | Does |
|---|---|
| `certapi send <url>` | Sends one request with a store certificate; `--warm` (via `daemon`), `--capture`, `--cookie-jar`, `--diff`, `--har`, `--trace`, `--wire`, `--retry`, and curl's `-b`, `-w`, `-C`, `--data-urlencode`, `--connect-to`, `--unix-socket`, `--pinnedpubkey` |
| `certapi batch [file\|-]` | Single-process streaming mTLS runner over a shared connection pool; auto-detects plain URLs or NDJSON lines from a file or stdin, emits `--ndjson` / `--json` summaries and `--stats` HDR latency percentiles (`-c`, `--ordered`, `--fail-fast`, `--max-body`, `--include-secrets`, `--timeout`, `--workspace`) |
| `certapi call <spec> <operationId>` | Calls an OpenAPI operation by name and checks the answer against the spec |
| `certapi run <name\|path\|.har>` | Runs saved requests, a collection, a chain or a HAR as a pass/fail suite with exit codes |
| `certapi doctor <url>` | Connects stage by stage and names the stage that broke, with accepted CAs, `--ja4` passive JA3/JA4/JA4S + Post-Quantum probes, and `--http3` QUIC diagnostics |
| `certapi audit <url>` | Security scanner checking TLS, Post-Quantum (`--probe-pq`), headers, auth, and JWT weaknesses (`--probe-jwt`); emits SARIF 2.1.0 (`--sarif`, `--fail-on`) |
| `certapi cors <url> --origin <o>` | Preflight, redirects, cookies, CORP/Timing-Allow-Origin verdict; `--audit`, `--diff`, `--from-har` / `--from-openapi`, `--suggest` |
| `certapi tls <host[:port]>` | Handshakes with any TLS service (STARTTLS and `--http3` QUIC too), showing the chain, accepted client CAs, and `--ja4` fingerprints + PQ readiness |
| `certapi serve` | Local mTLS gateway in front of one site or many: named sites, `--vhost`, `--browser` for SSO flows, HTTP/2 + gRPC forwarding (`--h2-listener`), and async canary shadowing (`--shadow`) |
| `certapi pki` | Local Root/Intermediate CA, leaf issuance, revocation, CRL distribution, live RFC 6960 OCSP responder, and optional PKCS#11 HSM signing (`--pkcs11-module`) |
| `certapi mitm` | Dynamic TLS-intercepting proxy with full Root→Intermediate→Leaf chain (`--ca-dir`, `--export-ca`), secret redaction, and HAR 1.2 export |
| `certapi map <url>` | Authenticated portal crawler that maps endpoints and exports OpenAPI 3.1 specs and workspace collections |
| `certapi guard` | Continuous certificate expiry & endpoint health monitor with Prometheus `/metrics` endpoint and webhook alerts |
| `certapi twin` | Synthesizes a stateful offline digital twin from `--openapi` and/or `--har` with CRUD inference, latency replay, `--diff <upstream-url>` comparison, and `--chaos-rate` faults |
| `certapi trace` | Zero-proxy Windows ETW kernel SChannel and .NET `System.Net.Security` TLS handshake tracer with `--replay-events` offline replay |
| `certapi ui` | Embedded Cyclorama Dawn v2.3.2 loopback web workbench (`--webview` app mode) sharing your Windows certificate store and workspace |
| `certapi tui` | Interactive split-pane terminal workbench for SSH, Windows Terminal, and Server Core |
| `certapi daemon` | Background warm connection pool (`start \| status \| stop`) used by `certapi send ... --warm` |
| `certapi mock` | Standing test server over HTTP, HTTPS or mTLS, or HAR replay with optional `--cors` and `--fast` (zero-allocation `/ok` and `/ping` benchmark responder) |
| `certapi grpc list\|call` | gRPC behind mutual TLS via reflection, `--protoset`, or built-in `--proto <file.proto>` compiler; gRPC-Web & schemaless protobuf wire decoding |
| `certapi token` | OAuth 2.0 client-credentials, password, refresh, device code, auth-code + PKCE, `private_key_jwt` (Windows store or `--pkcs11-module`), `tls_client_auth` |
| `certapi ws` / `certapi sse` | WebSocket and Server-Sent Events through the same certificate |
| `certapi signalr` / `certapi mqtt` | SignalR hub (invoke, stream, listen) and MQTT broker (`mqtts://`, `wss://`) with client certificates |
| `certapi browse <url>` | Renders a certificate-protected page in WebView2: screenshot, PDF, DOM, script result (standard R2R build) |
| `certapi crawl <url>` | Walks a site's links with the certificate: broken links or offline mirror |
| `certapi fuzz <url>` | Probes a wordlist to map an undocumented API, with optional `--raw-engine` pooled HTTP/1.1 raw socket probing |
| `certapi bench <url>` | Fixed-memory `152 KB` `HdrHistogram` latency stats (`min`/`p50`/`p90`/`p99`/`max`) over pooled connections, `--raw-engine`, HTTP/1.1 `--pipeline <depth>`, or multiplexed HTTP/2 `--streams` |
| `certapi import` / `certapi export` | cURL, Postman, Insomnia, Bruno, OpenAPI, WSDL, `.http`, HAR, workspaces, code snippets, markdown notes |
| `certapi mcp` | Model Context Protocol server for an AI agent, behind a host allowlist |

Also: `certs` (including `--providers` and `--pkcs11-module` for CNG, TPM 2.0 TBS, and PKCS#11), `curl`, `trust`, `proxy`, `connections`, `config`, `selftest`, `update`, and `completion` for PowerShell, Bash and Zsh tab completion. Every flag is in [`wiki/21-CLI-Reference.md`](../wiki/21-CLI-Reference.md).

```powershell
certapi send https://internal.corp/api/orders --cert "CN=matt"
certapi send https://internal.corp/auth --capture token=access_token --workspace team.json
certapi run "internal api" --env Prod --json
certapi doctor https://internal.corp/api/orders --cert "CN=matt" --ja4
certapi audit https://api.corp/me --cert "CN=matt" --probe-pq --sarif report.sarif --fail-on high
certapi grpc call https://api.internal:5001 my.pkg.Greeter/SayHello --proto greeter.proto -d '{"name":"world"}'
certapi pki init --dir ./pki; certapi pki issue --dir ./pki --cn api.local --san api.local
certapi serve https://internal.corp --port 8819 --cert "CN=matt" --h2-listener
certapi serve https://api.corp --port 8819 --cert "CN=matt" --shadow https://canary.corp --shadow-diff diffs.json
certapi daemon start; certapi send https://internal.corp/api/orders --cert "CN=matt" --warm
certapi batch urls.txt -c 16 --cert "CN=matt" --ndjson --stats
certapi bench https://api.internal/health -n 5000 -c 16 --streams 16
certapi bench http://127.0.0.1:8770/ok -n 100000 -c 16 --pipeline 16
certapi fuzz https://api.internal -w endpoints.txt --concurrency 16 --raw-engine
certapi mock --port 8770 --fast --quiet
certapi trace --process dotnet --errors-only --out tls-errors.jsonl
certapi ui --webview
certapi mitm --port 8888 --ca-dir ./mitm-ca --export-har capture.har
certapi map https://portal.corp/ --cert "CN=matt" --openapi portal.json
certapi twin --openapi portal.json --har capture.har --port 8899 --chaos-rate 0.05
certapi guard https://api.corp/health --cert "CN=matt" --listen-port 9108
certapi certs --providers
certapi --version
```

Body goes to stdout, diagnostics to stderr. Exit codes: `0` success · `1` failure · `2` usage · `3` data.

## Configuration

Nothing is required. Optional:

- `certapi.config.json`, found by walking up from the working directory, or named with `--config` or `CERTAPI_CONFIG`, or at `%APPDATA%\certapi\config.json`. Profiles hold certificate, proxy, bypass list, `caFile`, `tlsMin`, `connectTimeout`, revocation, retries, timeout, workspace, standing headers, and a whole `serve` gateway; `--profile corp` selects one, typed flags win, `--no-config` ignores all of it. Any value may be `${env:NAME}`. `certapi config show` prints the active profile with secrets masked.
- **Networks:** System proxy (WPAD/PAC) is the default; `HTTPS_PROXY`/`NO_PROXY` are honoured (`--no-env-proxy` ignores them); `--proxy` (http or socks), `--pac <url|file>`, `--no-proxy`, `--noproxy <list>` override per run; `--offline` touches nothing but the request; `-4`/`-6` pick an address family. A TLS-intercepting proxy's private root goes in `--ca-file`, not `--insecure`. A pin can name the leaf, issuer (`trust add --ca`), or public key (`--spki`).
- **Certificates:** `--cert` by subject or thumbprint, narrowed by `--cert-issuer`/`--cert-serial`; `--cert-file` for PEM/PFX; `--cert-pin` or `CERTAPI_CERT_PIN` for a smart card or HSM in a headless job; `certapi certs --providers` inspects pluggable `ICertificateProvider` backends (Windows CNG store, TPM 2.0 TBS, and PKCS#11 modules).
- **Gateway (`serve`):** Fronts named sites (`--upstream api=https://api.corp`), per-site certs/trust/Windows auth/headers (`--routes <file>` or `serve.sites`), one origin per site (`--vhost`), HTTP/2 + gRPC forwarding (`--h2-listener`), and `--allow` hosts; `--check` prints the routing table without starting. Supports `--browser`, `--cookie-jar`, `--auto-token`, `--windows-auth`, and LAN sharing (`--listen` + `--token`).
- `{{env:NAME}}` in a request reads the process environment, so CI credentials are never stored.
- Live workspace state lives in `%APPDATA%\CertApiTester\state.json` via atomic temp-file writes with DPAPI-encrypted secrets (tokens, cookies, passwords, secret variables, stored bodies), paired with live O(1) append-only `CWAL` + `.history.idx` (`WorkspaceWal`) history persistence in `certapi ui` under cross-process named locks (cleared in lockstep by `ApiTester.App.exe` on clear or replace). `certapi export workspace` strips secrets by default.

## Tested On

- Windows 11 23H2 · .NET 10 SDK 10.0.404 or later
- Windows Server 2022 · headless `certapi` only
- GitHub Actions `windows-latest` on every push: build with warnings as errors, then `dotnet test`
- *Not* tested: Windows 10 before 22H2, ARM64 Windows. Probably works, no promises.

## Known Issues

- The Rendered view and `certapi browse` need the Edge WebView2 runtime. Windows 10 and 11 ship it; without it that one tab (or command) says so and everything else works. Native AOT CLI builds (`-p:CertapiAot=true`) omit `certapi browse` (40 commands vs 41 in the standard R2R build) to remain WebView2-free while keeping `certapi batch` and the embedded `certapi ui` workbench.
- `grpc --grpc-web` carries unary and server-streaming calls only (gRPC-Web cannot stream requests or use bidirectional server reflection); supply `--proto`, `--protoset`, or `--wire` for schemaless protobuf wire decoding.
- `certapi mqtt` does QoS 0 and 1, not 2; `certapi signalr` speaks the JSON hub protocol over WebSockets only.
- gRPC proxying in `certapi serve` requires `--h2-listener` (built-in RFC 9113 HTTP/2 listener over `TcpListener`/`SslStream` supporting plaintext `h2c` or TLS ALPN `h2`); `--h2-listener` cannot be combined with `--vhost`, `--listen`, `--tls-trust`, `--record`/`--replay`, or browser/header rewriting flags. The default HTTP/1.1 listener forwards REST, SSE, and WebSockets.
- Live ETW capture in `certapi trace` requires membership in Windows `Performance Log Users` or an elevated prompt; `--replay-events <file.jsonl>` works offline with no special privileges.
- Direct PKCS#11 `C_Sign` (`--pkcs11-module`) supports OAuth `private_key_jwt` (`token`) and local CA/OCSP signing (`pki`); Windows SChannel mTLS transport uses the Windows Personal certificate store / CNG KSPs.
- `--http3` is Windows 11 / Server 2022 and direct connections only, and needs the release's `msquic.dll` beside the exe (`certapi update` and Scoop install it).
- Through a proxy, TLS version, cipher, and certificate-presented details are not visible (`--no-proxy` restores them).
- Over the plaintext gateway, `__Host-`/`__Secure-` cookies cannot work; use `serve --tls`.
- `serve --rewrite-body` rewrites absolute URLs only in readable UTF-8 text bodies up to 32 MB; `--vhost` gives each upstream its own origin and needs no rewriting.
- `serve --windows-auth` answers the upstream's challenge, not the proxy's.
- `certapi doctor` cannot probe through a SOCKS proxy; `send --debug --trace` can.
- A proxy that itself requires a client certificate (mTLS to the proxy) is not supported by .NET's HTTP stack.
- `--pac` and `--cert-pin` are Windows-only (WinHTTP, CNG).
- `--sni` works on direct connections only; through a proxy it is refused.

## Build From Source

```powershell
dotnet build -c Release -warnaserror
dotnet test -c Release --no-build --filter "Category!=StoreRoundTrip"

# Standard self-contained R2R CLI (41 commands, includes WebView2 browse)
dotnet publish src/ApiTester.Cli -c Release -r win-x64 --self-contained true -o publish

# Native AOT CLI (40 commands including certapi batch and embedded certapi ui, ~19.9 MiB single binary, omits WebView2 browse)
dotnet publish src/ApiTester.Cli -c Release -r win-x64 -p:CertapiAot=true -o publish-aot

# Release bundle with multi-call .cmd shims, SHA256SUMS.txt, and Scoop certapi.json
.\scripts\package-release.ps1 -OutputDir dist
```

Windows only; the desktop app is WPF.
