# 29. Certapi Studio

**Certapi Studio** (`certapi ui`) is a self-contained, 10-panel local web workbench built straight into
`certapi.exe` — including the ~22.9 MiB Native AOT build and the portable Linux `net10.0` build. It
serves its HTML, CSS, JavaScript, and self-hosted Cyclorama Dawn fonts directly from embedded
resources over `127.0.0.1` with zero external CDN calls, zero Node.js runtime, and zero administrator
rights.

It shares the same certificate store, DPAPI-encrypted `state.json`, and `WorkspaceWal` history engine
as `certapi.exe` and `ApiTester.App.exe`, so requests, environments, and history appear in every
front end.

## Starting Studio

```powershell
# Launch on 127.0.0.1:8820 and open your default browser
certapi ui

# Open in a chromeless Edge/Chrome app-mode window
certapi ui --webview

# Pick a random free port and print the authenticated launch URL without opening a browser
certapi ui --port 0 --no-browser

# Use a separate workspace file instead of %AppData%\CertApiTester\state.json
certapi ui --workspace .\team-workspace.json

# Launch in corporate read-only safe mode (blocks mutating methods and active probes)
certapi ui --safe-mode
```

In the release archives (`certapi-<version>-win-x64-aot.zip` and `certapi-<version>-win-x64-r2r.zip`),
double-clicking `certapi-studio.cmd` runs `certapi.exe ui --webview` for a standalone desktop-style
window without downloading the WPF desktop executable.

## The ten panels

| Panel | What it does |
|---|---|
| **Request** | Full mTLS HTTP/1.1, HTTP/2, and HTTP/3 request builder with Windows store cert picker, environment selector, headers, bodies, and formatted response views |
| **History & WAL Search** | Instant search over append-only `WorkspaceWal` request history without rewriting `state.json` on every request |
| **Doctor** | Stage-by-stage connection diagnostics with a live interactive Cyclorama Dawn concentric SVG seal, server-accepted CA list, and one-click HTML report export |
| **Audit** | TLS/mTLS, security header, CORS, and Post-Quantum `X25519MLKEM768` posture checks with severity badges and offline HTML report export |
| **Bench** | Latency load tests backed by `HdrHistogram` with live percentile summaries (`p50`, `p90`, `p99`, `max`) and RPS readout |
| **Chains** | Run multi-step workspace chains with live variable capture inspection |
| **Auth Inspector** | 100% offline decoder for JWT, SAML 2.0, X.509/CRL/OCSP/ASN.1, SPNEGO/NTLM (with NTLMv2 hashes redacted), and OIDC JSON |
| **Cert Health** | Fleet certificate expiry radar across your local store and remote `https://` targets |
| **GraphQL** | Schema introspection (SDL and summary), typed variable queries, and JSON path selection |
| **Diff-Env & PKI Lab** | Staging-vs-production contract drift comparison and local Root/Intermediate CA management |

## Security model

Because Studio can present client certificates from your Windows Personal store, it runs behind strict
local isolation:

- **Loopback only:** Listens exclusively on `127.0.0.1` using a raw TCP socket — never binds to
  `0.0.0.0` and requires no Windows URL-ACL reservations.
- **One-time bootstrap token & `HttpOnly` cookie:** Startup prints a single-use launch URL carrying a
  256-bit token. Opening it exchanges the token for a `SameSite=Strict; HttpOnly` session cookie and
  strips the token from browser history.
- **Host, Origin, and CSRF checks:** Every request validates a loopback `Host` header (blocking DNS
  rebinding), rejects cross-site `Origin` headers, and requires a per-session CSRF header on state-changing
  API calls.
- **Strict Content Security Policy:** Zero inline `<script>` or `<style>` execution, zero external
  network fetches, and DOM rendering without `innerHTML`.
- **Safe JSON-only report export:** The `/api/report/html` endpoint accepts structured JSON report
  payloads and renders hash-locked Cyclorama Dawn HTML server-side, never echoing arbitrary raw HTML.
- **Corporate `--safe-mode`:** Starting with `certapi ui --safe-mode` (or `"safeMode": true` in
  `certapi.config.json`) displays a persistent read-only banner and enforces the same server-side
  write/mutation blocks as the CLI.

## Options

| Option | Purpose |
|---|---|
| `--port <n>` | Loopback TCP port to listen on (default `8820`; `0` picks an ephemeral free port) |
| `--workspace <file>` | Workspace `state.json` file to read and save history to |
| `--no-browser` | Print the authenticated launch URL and wait without opening a browser |
| `--webview` | Open in a chromeless Edge or Chrome app-mode window (cannot be combined with `--no-browser`) |

Exit codes: `0` clean shutdown (`Ctrl+C`), `1` runtime/bind error, `2` bad options.

Next: [Security Audit & HTML Reports](30-Security-Audit-and-HTML-Reports.md).
