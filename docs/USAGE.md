# certapi Quick Reference, Configuration & Known Issues

Install alternatives, sample CLI output, command overview, configuration summary, tested environments, known issues, and build commands for `certapi`. For the complete 28-chapter handbook and every CLI option see [`wiki/README.md`](../wiki/README.md) and [`wiki/21-CLI-Reference.md`](../wiki/21-CLI-Reference.md).

## Install Options

- **Direct release binaries:** Download `certapi.exe` (CLI) and `ApiTester.App.exe` (WPF desktop app) from the [latest release](https://github.com/Real-Fruit-Snacks/certapi/releases/latest). Both are self-contained with no installer and no admin rights. Add the folder to `PATH` to run `certapi` from any prompt; `certapi update` replaces both after verifying GitHub's published SHA-256.
- **Scoop:** `scoop install https://github.com/Real-Fruit-Snacks/certapi/releases/latest/download/certapi.json` (then `scoop update certapi`).
- **Offline & Supply Chain:** Copy both executables (plus `msquic.dll` for `--http3`) across — zero network or `.NET` install required. Every release includes `SHA256SUMS.txt` (attested with GitHub SLSA build provenance), a CycloneDX 1.5 SBOM (`certapi-<version>.cdx.json`), WinGet 1.9 manifest generator (`tools/generate-winget.ps1`), and the offline dev kit `certapi-<version>-dev-windows-x64.zip` ([Developing offline](../CONTRIBUTING.md#developing-offline)).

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

Three front ends over one engine (`ApiTester.Core`). The WPF desktop app (`ApiTester.App.exe`) and embedded **Certapi Studio** web workbench (`certapi ui` / `certapi-studio.cmd`) cover interactive workflows; `certapi` ships **46 commands** in the standard self-contained R2R build (including `browse`) and **45 commands** in both the Native AOT build (`-p:CertapiAot=true`, `22.2 MiB`, omitting WebView2 `browse`) and the cross-platform portable Linux/macOS `net10.0` build (`-p:CertapiPortable=true`). Global `--safe-mode` enforces corporate read-only mode across every command and front end.

| Command | Does |
|---|---|
| `certapi send <url>` | Sends one request with a store certificate; `--warm` (via `daemon`), `--capture`, `--cookie-jar`, `--diff`, `--har`, `--trace`, `--wire`, `--retry`, and curl's `-b`, `-w`, `-C`, `--data-urlencode`, `--connect-to`, `--unix-socket`, `--pinnedpubkey` |
| `certapi batch [file\|-]` | Single-process streaming mTLS runner over a shared connection pool; auto-detects plain URLs or NDJSON lines from a file or stdin, emits `--ndjson` / `--json` summaries and `--stats` HDR latency percentiles (`-c`, `--ordered`, `--fail-fast`, `--max-body`, `--include-secrets`, `--timeout`, `--workspace`) |
| `certapi call <spec> <operationId>` | Calls an OpenAPI operation by name and checks the answer against the spec |
| `certapi run <name\|path\|.har>` | Runs saved requests, a collection, a chain or a HAR as a pass/fail suite with exit codes |
| `certapi doctor <url>` | Connects stage by stage and names the stage that broke, with accepted CAs, `--ja4` passive JA3/JA4/JA4S + Post-Quantum probes, `--http3` QUIC diagnostics, and `--html-report <file>` with live Cyclorama Dawn SVG seal |
| `certapi audit <url>` | Security scanner checking TLS, Post-Quantum (`--probe-pq`), headers, auth, and JWT weaknesses (`--probe-jwt`); emits SARIF 2.1.0 (`--sarif`, `--fail-on`) and `--html-report <file>` |
| `certapi inspect [<val\|file\|->]` | 100% offline Auth & PKI decoder for JWT/JWS, SAML 2.0 (XML/Base64/Redirect), X.509/CRL/OCSP/ASN.1 PEM or DER, SPNEGO/NTLM (redacted), and OIDC metadata |
| `certapi certs --health` | Fleet certificate health radar auditing local store certificates and remote TLS endpoints concurrently for expiry windows, trust chains, and revocation (`--json`, `--prometheus`, `--html-report`) |
| `certapi workspace` | Git-native plain-text folder workspaces (`init`, `export-dir`, `import-dir`, `status`) using `.http` requests, `.env` variables, and `.gitignore`-protected `.env.local` secrets |
| `certapi cassette` | Time-travel `.certsnap` session cassettes (`record`, `inspect`, `replay`, `diff`, `export-har`) with automatic secret redaction and `--html-report` diffs |
| `certapi diff-env` | Cross-environment contract drift and regression radar (staging vs prod) checking status codes, OpenAPI `$ref` schemas, JSON fields, CORS, TLS downgrade, and latency (`--junit`, `--github-annotations`, `--html-report`) |
| `certapi graphql` | First-class GraphQL client (`introspect --sdl`, `query`, `subscribe` over RFC `graphql-transport-ws` and GraphQL-over-SSE) over mutual TLS |
| `certapi cors <url> --origin <o>` | Preflight, redirects, cookies, CORP/Timing-Allow-Origin verdict; `--audit`, `--diff`, `--from-har` / `--from-openapi`, `--suggest` |
| `certapi tls <host[:port]>` | Handshakes with any TLS service (STARTTLS and `--http3` QUIC too), showing the chain, accepted client CAs, and `--ja4` fingerprints + PQ readiness |
| `certapi serve` | Local mTLS gateway in front of one site or many: named sites, `--vhost`, `--browser` for SSO flows, HTTP/2 + gRPC forwarding (`--h2-listener`), and async canary shadowing (`--shadow`) |
| `certapi pki` | Local Root/Intermediate CA, leaf issuance, revocation, CRL distribution, live RFC 6960 OCSP responder, and optional PKCS#11 HSM signing (`--pkcs11-module`) |
| `certapi mitm` | Dynamic TLS-intercepting proxy with full Root→Intermediate→Leaf chain (`--ca-dir`, `--export-ca`), secret redaction, and HAR 1.2 export |
| `certapi map <url>` | Authenticated portal crawler that maps endpoints and exports OpenAPI 3.1 specs and workspace collections |
| `certapi guard` | Continuous certificate expiry & endpoint health monitor with Prometheus `/metrics` endpoint and webhook alerts |
| `certapi twin` | Synthesizes a stateful offline digital twin from `--openapi` and/or `--har` with CRUD inference, latency replay, `--diff <upstream-url>` comparison, and `--chaos-rate` faults |
| `certapi trace` | Zero-proxy Windows ETW kernel SChannel and .NET `System.Net.Security` TLS handshake tracer with `--replay-events` offline replay |
| `certapi ui` | **Certapi Studio** — embedded Cyclorama Dawn v2.3.2 loopback web workbench (`--webview` / `certapi-studio.cmd`) with 10 panels (Request + WAL search, Doctor + live seal, Audit, Bench HDR chart, Chains, Inspect, Cert Health, GraphQL, Diff Env, PKI Lab) and client-side HTML report export |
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
| `certapi import` / `certapi export` | cURL, Postman, Insomnia, Bruno, OpenAPI, WSDL, `.http`, HAR, workspaces, code snippets, markdown notes, typed mTLS SDKs (`export sdk csharp\|typescript\|python`), and zero-schema `.proto` inference (`export proto`) |
| `certapi mcp` | DLP-safe Model Context Protocol server for AI agents behind a host allowlist, path globs (`--allow-path`/`--deny-path`), `--read-only`, `--redact-pii`, `--redact-regex`, and `--summarize-above` response caching (`query_response`) |

Also: `certs` (including `--providers` and `--pkcs11-module` for CNG, TPM 2.0 TBS, and PKCS#11), `curl`, `trust`, `proxy`, `connections`, `config`, `selftest`, `update`, and `completion` for PowerShell, Bash and Zsh tab completion. Every flag is in [`wiki/21-CLI-Reference.md`](../wiki/21-CLI-Reference.md).

```powershell
certapi send https://internal.corp/api/orders --cert "CN=matt"
certapi send https://internal.corp/auth --capture token=access_token --workspace team.json
certapi run "internal api" --env Prod --json
certapi doctor https://internal.corp/api/orders --cert "CN=matt" --ja4 --html-report doctor.html
certapi audit https://api.corp/me --cert "CN=matt" --probe-pq --sarif report.sarif --fail-on high
certapi inspect ./token.jwt
certapi certs --health --target https://api.corp/health --warn-days 30 --fail-days 14 --html-report certs.html
certapi workspace init ./api-workspace
certapi cassette record session.certsnap --url https://api.corp/v1/orders --cert "CN=matt"
certapi diff-env --left-url https://staging.corp --right-url https://prod.corp --path /v1/health --html-report drift.html
certapi graphql introspect https://api.corp/graphql --sdl
certapi export sdk csharp --from-openapi openapi.json -o ApiClient.cs
certapi export proto --from-har capture.har -o inferred.proto
certapi mcp --cert "CN=matt" --allow internal.corp --read-only --redact-pii --summarize-above 16384
certapi grpc call https://api.internal:5001 my.pkg.Greeter/SayHello --proto greeter.proto -d '{"name":"world"}'
certapi pki init --dir ./pki; certapi pki issue --dir ./pki --cn api.local --san api.local
certapi serve https://internal.corp --port 8819 --cert "CN=matt" --h2-listener
certapi serve https://api.corp --port 8819 --cert "CN=matt" --shadow https://canary.corp --shadow-diff diffs.json
certapi daemon start; certapi send https://internal.corp/api/orders --cert "CN=matt" --warm
certapi batch urls.txt -c 16 --cert "CN=matt" --ndjson --stats
certapi bench https://api.internal/health -n 5000 -c 16 --streams 16 --html-report bench.html
certapi bench http://127.0.0.1:8770/ok -n 100000 -c 16 --pipeline 16
certapi fuzz https://api.internal -w endpoints.txt --concurrency 16 --raw-engine
certapi mock --port 8770 --fast --quiet
certapi trace --process dotnet --errors-only --out tls-errors.jsonl
certapi ui --webview
certapi --safe-mode send https://api.corp/health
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

- Windows 11 23H2 · .NET 10 SDK 10.0.405
- Windows Server 2022 · headless `certapi` only
- GitHub Actions `windows-latest` and `ubuntu-latest` (portable `net10.0` `-p:CertapiPortable=true`) on every push: build with warnings as errors, then `dotnet test`
- *Not* tested: Windows 10 before 22H2, ARM64 Windows, macOS. Probably works, no promises.

## Known Issues

- The Rendered view and `certapi browse` need the Edge WebView2 runtime. Windows 10 and 11 ship it; without it that one tab (or command) says so and everything else works. Native AOT CLI builds (`-p:CertapiAot=true`) and portable Linux/macOS builds (`-p:CertapiPortable=true`) omit `certapi browse` (45 commands vs 46 in the standard Windows R2R build) to remain WebView2-free while keeping `certapi batch` and embedded Certapi Studio (`certapi ui`).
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

# Standard self-contained R2R CLI (46 commands, includes WebView2 browse)
dotnet publish src/ApiTester.Cli -c Release -r win-x64 --self-contained true -o publish

# Native AOT CLI (45 commands including certapi batch and embedded Certapi Studio, ~22.2 MiB single binary, omits WebView2 browse)
dotnet publish src/ApiTester.Cli -c Release -r win-x64 -p:CertapiAot=true -o publish-aot

# Cross-platform portable net10.0 CLI for Linux/macOS (45 commands, omits WebView2 browse)
dotnet build src/ApiTester.Cli -c Release -p:CertapiPortable=true -warnaserror
dotnet publish src/ApiTester.Cli -c Release -r linux-x64 -p:CertapiPortable=true --self-contained true -o publish-linux

# Release bundle with 20 multi-call .cmd shims, certapi-studio.cmd, CycloneDX 1.5 SBOM, WinGet 1.9 manifests, SHA256SUMS.txt, and Scoop certapi.json
.\scripts\package-release.ps1 -OutputDir dist
```

Windows desktop app (`ApiTester.App.exe`) is WPF on Windows; the CLI and Certapi Studio build cleanly for both Windows (`net10.0-windows`) and portable Linux/macOS (`net10.0` via `-p:CertapiPortable=true`).
