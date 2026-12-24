# 30. Security Audit & HTML Reports

`certapi` includes a built-in defensive security posture scanner (`certapi audit`), passive TLS
fingerprinting with Post-Quantum probing (`doctor --ja4`), corporate read-only guardrails
(`--safe-mode`), and self-contained offline HTML5 reports (`--html-report`) that you can attach to
tickets, PRs, or compliance reviews with zero external dependencies.

## Auditing an endpoint (`certapi audit`)

`certapi audit <url>` probes an endpoint's TLS/mTLS configuration, certificate expiry window,
security headers (HSTS, CSP, `X-Content-Type-Options`, `Referrer-Policy`, cookies), CORS reflection,
and optional JWT/BOLA controls:

```powershell
# Passive TLS, certificate expiry, and security-header audit
certapi audit https://api.corp/v1/orders --cert "CN=Service Client"

# Emit GitHub Code Scanning SARIF 2.1.0 and fail CI on high/critical findings
certapi audit https://api.corp/v1/orders --cert "CN=Service Client" --sarif audit.sarif --fail-on high

# Probe TLS 1.3 Post-Quantum X25519MLKEM768 key exchange and export a standalone HTML report
certapi audit https://api.corp/v1/orders --probe-pq --html-report audit-report.html

# Check CORS reflection for a browser origin and output JSON
certapi audit https://api.corp/v1/orders --origin https://portal.corp --json
```

### Active JWT and BOLA/IDOR checks

When you have authorization to test identity boundaries in a non-production environment:

```powershell
# Test alg=none and stripped-signature JWT handling
certapi audit https://staging.corp/v1/profile --token "$JWT_A" --probe-jwt

# BOLA/IDOR diff: replay the same endpoint with a second bearer token or client certificate
certapi audit https://staging.corp/v1/orders/1042 --token "$JWT_A" --swap-token "$JWT_B"
certapi audit https://staging.corp/v1/orders/1042 --cert "CN=User A" --swap-cert "CN=User B"
```

## JA4 TLS fingerprints and Post-Quantum probes (`doctor --ja4`)

Add `--ja4` to `certapi doctor` to record passive JA3, JA4, and JA4S TLS fingerprints alongside an
active Post-Quantum hybrid key exchange check (`X25519MLKEM768`, IANA group `0x11ec`) and middlebox
interception heuristics:

```powershell
certapi doctor https://api.corp/health --cert "CN=My Client" --ja4
certapi doctor https://api.corp/health --http3 --json
certapi doctor https://api.corp/health --cert "CN=My Client" --ja4 --html-report doctor-report.html
```

## Self-contained HTML reports (`--html-report`)

Six diagnostic and comparison commands emit standalone, offline Cyclorama Dawn HTML5 reports:

| Command | What `--html-report <file>` includes |
|---|---|
| `certapi doctor` | Stage-by-stage timings, live concentric SVG seal (dark & light theme toggle), server chain, accepted client CAs, JA4/PQ details |
| `certapi audit` | Severity summary strip, rule findings, remediation guidance, TLS and header posture |
| `certapi certs --health` | Local store + remote endpoint certificate expiry table, status counts, days remaining |
| `certapi bench` | Percentile latency breakdown (`p50`/`p90`/`p99`/`max`), RPS, error summary, histogram chart |
| `certapi diff-env` | Breaking/warning/info drift classification, status/schema/header/CORS/TLS diffs |
| `certapi cassette diff` | Side-by-side golden-master response comparison |

Every generated HTML report is:

- **100% offline:** Zero external fonts, scripts, stylesheets, or telemetry calls.
- **Hash-locked CSP:** Embedded style and script blocks are pinned by exact SHA-256 hashes in the
  document's `Content-Security-Policy` meta tag (`default-src 'none'`).
- **Redacted by default:** `Authorization`, `Cookie`, `Set-Cookie`, JWTs, query secrets, and sensitive
  fields are scrubbed before rendering.

## Corporate read-only safe mode (`--safe-mode`)

Pass `--safe-mode` on any command — or pin `"safeMode": true` in `certapi.config.json` (at the top
level or inside a profile) — to lock `certapi` into strict read-only inspection mode:

- Permits `GET`, `HEAD`, `OPTIONS`, and read-only GraphQL `query` / introspection operations.
- Refuses mutating HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`), WebSocket/MQTT/SignalR
  writes, active security probes (`--probe-jwt`, `--swap-token`, `--swap-cert`, `--probe-pq`),
  host trust-store edits, and proxy mutations with exit code `2`.
- Refuses a `GET` that asks the server to treat it as one of those, with a header such as
  `X-HTTP-Method-Override: DELETE`.
- Automatically enables `--read-only` when starting `certapi mcp`.
- Can only tighten: once enabled in config, there is no command-line flag to disable it.

```powershell
# Safe read-only production diagnosis
certapi --safe-mode doctor https://prod.corp/health --cert "CN=Ops Reader" --html-report prod-doctor.html

# Safe passive audit (active probes and mutations are automatically blocked)
certapi --safe-mode audit https://prod.corp/v1/status --cert "CN=Ops Reader" --no-legacy-tls-probe
```

Next: [Offline Auth Inspector & Cert Health](31-Offline-Auth-Inspector-and-Cert-Health.md).
