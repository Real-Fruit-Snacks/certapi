# 20. MCP Server (for AI agents)

`certapi mcp` runs a [Model Context Protocol (MCP)](https://modelcontextprotocol.io) server so an AI
(artificial intelligence) agent can make **mutual-TLS (mTLS — Transport Layer Security)** API
(application programming interface) calls — using a certificate **you** pin at launch, bounded by a
host allowlist, path globs, read-only guardrails, pre-LLM DLP (data loss prevention) redaction, and
session circuit breakers. The agent never handles the certificate or private key itself.

It speaks JSON-RPC (JavaScript Object Notation Remote Procedure Call) 2.0 over **stdio** by default,
or over loopback-only **Streamable HTTP** (`--http <port>`, `127.0.0.1` only, zero admin rights).

## Start it

```powershell
# Minimal host-scoped launch over stdio
certapi mcp --cert "CN=Agent Client" --allow api.example.com

# Enterprise safe preset: read-only + PII redaction + 16 KiB JSON distillation + 100-call cap
certapi mcp --cert "CN=Agent Client" --allow api.corp --preset safe

# Verify cert, allowlist, DLP policy, embedded handbook, and live JSON-RPC round-trip before connecting
certapi mcp --cert "CN=Agent Client" --allow api.corp --preset safe --self-check
```

`--print-config` writes the exact configuration block for your MCP host and exits without starting
the server:

```powershell
certapi mcp --cert "CN=Agent Client" --allow api.example.com --preset safe --print-config claude
certapi mcp --cert "CN=Agent Client" --allow api.example.com --preset safe --print-config codex
certapi mcp --cert "CN=Agent Client" --allow api.example.com --http 8833 --print-config vscode
```

```json
{
  "mcpServers": {
    "certapi": {
      "command": "C:\\Program Files\\certapi\\certapi.exe",
      "args": [ "mcp", "--cert", "CN=Agent Client", "--allow", "api.example.com", "--preset", "safe" ]
    }
  }
}
```

Supported `--print-config` hosts: `claude` (`claude-desktop`, `claude-code`), `vscode` (`code`),
`cursor`, `windsurf`, `zed`, `antigravity`, and `codex` (emits TOML for `~/.codex/config.toml`).
When `--http <port>` is present, `--print-config` emits a Streamable HTTP block pointing at
`http://127.0.0.1:<port>/mcp` referencing `CERTAPI_MCP_TOKEN`. File paths (`--workspace`, `--cert-file`,
`--cassette`, `--openapi`, `--audit-log`, `--record-cassette`) are expanded to full paths. Global options
(`--safe-mode`, `--config`, `--profile`, …) are kept, so the server your host starts has the same limits.
Secrets (`--cert-pin`, `--cert-password`, `--proxy-user`, `--http-token`, and a `--proxy-header` with a
credential) are refused — pass them via
environment variables (`CERTAPI_CERT_PIN`, `CERTAPI_MCP_TOKEN`) instead.

## Tools exposed (25 tools)

| Tool | Does |
|---|---|
| `send_request` | Make an mTLS request (method, URL, headers, body) to an allowed host. Redirects are never followed |
| `run_saved` | Run a saved request by path with its saved transport, auth, assertions, and capture rules |
| `run_chain` | Run a saved chain by name as one unit, emitting progress notifications per step and checking every resolved URL against the allowlist |
| `list_saved` | List saved requests from the workspace (credential query params redacted) |
| `list_environments` | List environment names for `run_saved`/`run_chain`'s `env` argument — variable values are never returned |
| `list_certificates` | List available client certificates in the Windows store |
| `ws_exchange` | Open a WebSocket on an allowed host, send messages (blocked under `--read-only`), and return replies |
| `sse_read` | Read a Server-Sent Events stream on an allowed host and return events plus `lastEventId` |
| `cors_check` | Check browser CORS preflight/actual rules, WebSocket `Origin`, policy diffs (`diffUrl`), audits, and server config suggestions |
| `doctor` | Run the stage-by-stage connection doctor (URL, proxy, DNS, TCP, TLS, accepted CAs, HTTP) against an allowed URL |
| `security_audit` | Run a defensive TLS/mTLS, certificate expiry, security header, CORS, and optional PQ posture audit against an allowed URL (active probes blocked under `--read-only`) |
| `inspect_cert` | Inspect full X.509 details for a store certificate offline |
| `inspect_token` | Decode a JWT header, claims, scopes, roles, and expiry offline |
| `inspect_auth` | Decode inline JWT, SAML 2.0 XML/Base64/Deflate, ASN.1/X.509/CRL/OCSP, SPNEGO/NTLM (NTLMv2 redacted), or OIDC JSON offline |
| `cert_health` | Audit local store certificates and optional inline `https://` allowed targets for expiry windows. Uses an `http://` proxy given with `--proxy` (any other target connection is direct) and reports a key that is not one of the `--pinnedpubkey` pins |
| `diff_known_good` | Compare a saved request's live response against its stored known-good baseline |
| `diff_env` | Compare two environments or explicit URLs for status, schema, header, CORS, TLS, and latency drift (safe read-only methods by default) |
| `graphql_introspect` | Run GraphQL `__schema` introspection (summary or SDL) over mTLS (allowed under `--read-only`) |
| `graphql_query` | Run a GraphQL query (or mutation when not in `--read-only`) with variables and `--summarize-above` distillation |
| `export_sdk` | Generate typed C#, TypeScript, or Python mTLS client code from launch-pinned `--openapi`/`--cassette` or inline OpenAPI/proto text |
| `cassette_inspect` | Inspect the launch-pinned `--cassette` `.certsnap` archive (always redacted) |
| `query_response` | Paginate or slice (`select`, `offset`, `limit`) a large JSON response handle distilled by `--summarize-above` |
| `wiki_search` | Search the embedded offline `certapi` handbook (all chapters, commands, and flags) with zero network calls |
| `session_summary` | Inspect live session metrics: call counts, remaining circuit-breaker budget, recent policy blocks, redaction count, audit head hash, and cassette count |
| `self_test` | Prove the mTLS path end to end against a built-in loopback server |

## Built-in prompt runbooks, resources & completions

### Prompt runbooks (`prompts/list`, `prompts/get`)

Six structured expert workflows appear directly in MCP hosts that support slash-command prompts:

| Prompt | Arguments | Purpose |
|---|---|---|
| `triage_mtls_failure` | `url` (required), `cert` | Walks through `certapi://session/policy`, `doctor`, `list_certificates`, and offline troubleshooting guides |
| `security_audit_endpoint` | `url` (required) | Combines `security_audit`, `doctor`, and `cors_check` into a severity-ordered remediation report |
| `compare_staging_vs_prod` | `envA` (required), `envB` (required), `filter` | Runs safe read-only `diff_env` across two environments and flags breaking regressions |
| `inspect_expiring_certs` | `warnDays` | Audits `certapi://certs/health` and inspects expiring certs for renewal planning |
| `debug_auth_token` | `tokenOrOrigin` (required) | Decodes JWT, SAML, X.509/ASN.1, SPNEGO/NTLM, or OIDC artifacts completely offline |
| `generate_typed_client` | `language` (required) | Generates a typed `csharp`, `typescript`, or `python` mTLS SDK from pinned sources |

### Resources & URI templates (`resources/list`, `resources/templates/list`, `completion/complete`)

Every MCP session exposes live read-only resources (all filtered through the central DLP redaction
pipeline when `--redact-pii` or `--redact-regex` is active):

- **`certapi://wiki/index`** and template **`certapi://wiki/{slug}`** — The complete offline embedded
  handbook in Markdown (zero network access; agents can look up exact flags before calling tools).
- **`certapi://session/policy`** — Machine-readable active guardrails (pinned cert thumbprint, host
  allowlist, path globs, read-only state, dry-run flag, and remaining call/byte budgets).
- **`certapi://session/stats`** — Live session call counters, policy blocks, redactions, and audit head hash.
- **`certapi://certs/health`** — Offline Windows certificate store expiry summary.
- **`certapi://requests/{path}`**, **`certapi://environments/{name}`**, and **`certapi://chains`** —
  Workspace definitions with auth secrets, secret variable values, and inline credentials redacted.

`completion/complete` autocompletes chapter slugs (`certapi://wiki/{slug}`), saved request paths,
environment names, local store certificate subjects, and SDK languages (`csharp`, `typescript`, `python`).

### Protocol revisions & progress streaming

The server is **dual-era**: handshake-era clients (`initialize`, revisions `2024-11-05` through
`2025-11-25`) and stateless `2026-07-28` clients (`server/discover` and `_meta` protocol headers)
work on the same process. When a request supplies `_meta.progressToken`, multi-step tools (`doctor`,
`security_audit`, `run_chain`, `diff_env`, `ws_exchange`, `sse_read`) emit `notifications/progress`
updates while they work. Over `--http` these arrive as events of the response's stream.

## Enterprise DLP guardrails, circuit breakers & flight recorder

`certapi mcp` is built for locked-down corporate environments where agents need **capability without
keys, mutations, or data exfiltration**:

- **Pinned certificate & host allowlist** — `--cert` (or `--cert-file`) pins the client identity and
  `--allow <host>` restricts every upstream URL (including every chain step and stream).
  Redirects are never followed. Pass `--allow-any` to acknowledge an unrestricted allowlist explicitly.
- **Read-only mode (`--read-only` / `--safe-mode`)** — Allows `GET`, `HEAD`, `OPTIONS`, and read-only
  GraphQL `query` / introspection operations; refuses mutating HTTP methods, outbound
  `ws_exchange` writes, mutating `cors_check`, `diff_env` mutations, and active `security_audit` probes.
  A header that asks the server for another method (`X-HTTP-Method-Override`, `X-HTTP-Method`,
  `X-Method-Override`) is judged as that method, in saved requests too.
- **Canonical path globs (`--allow-path`, `--deny-path`)** — Enforces `*`, `**`, and `?` path globs
  after rejecting `..` dot segments, encoded slashes (`%2f`/`%5c`), and control characters. Deny wins.
  A denied path is also compared without its `;parameters`, so `/admin/**` covers `/admin;a=1/x`.
- **Pre-LLM DLP redaction (`--redact-pii`, `--redact-regex`)** — Centrally scrubs `Authorization`,
  `Cookie`, `Set-Cookie`, JWTs, SSNs, Luhn-valid payment cards, emails, and custom linear-time
  `NonBacktracking` regex matches across every tool response, resource, prompt, completion, and log
  notification before JSON-RPC output or response caching. JSON numbers are checked for cards and
  custom patterns too; one that matches becomes the marker text. A body is unpacked
  and read as the text it is, in whatever charset and form part by form part. Credentials go first, then
  what the patterns match. Its bytes stay as they were when nothing is found. A body is left out, and a note
  says so, when part of it cannot be read as text, when it unpacks to more than `--max-body`, or when a
  `--redact-regex` would need a charset that certapi does not know. One of a picture, sound, video, font,
  PDF or ZIP type is returned as it came. UTF-16 text with neither a byte order mark nor an ASCII character
  can be taken for UTF-8, so a pattern of your own can miss a match in it. A pattern that takes more than a
  second withholds the answer.
- **Context distillation (`--summarize-above <size>`)** — Stores valid non-truncated JSON bodies larger
  than `<size>` (after DLP redaction) in a bounded per-session LRU cache (16 entries / 32 MiB max) and
  returns a compact schema summary + handle queryable via `query_response`. A body whose summary would not
  be smaller is returned whole, and long texts in the sample are cut.
- **Runaway-agent circuit breakers (`--max-calls`, `--rate-limit`, `--budget-bytes`)** — Caps total
  session calls, calls per sliding 60-second window, or cumulative response bytes. `session_summary`
  remains readable even after a breaker trips so the agent can explain why it stopped.
- **Dry-run mode (`--dry-run`)** — Validates host, path, read-only, cert, and variable policies and
  returns a redacted `wouldSend` request preview without opening a single network socket. Saved requests
  and chains are shown with their variables filled in and secrets as `REDACTED`; values that only an
  earlier step of a chain can give are listed as `fromEarlierSteps`.
- **Tamper-evident hash-chained audit log (`--audit-log`, `--verify-audit`)** — Operator-pinned
  append-only JSONL recording sequence numbers, timestamps, tool names, **SHA-256 argument hashes**
  (never raw secrets), policy verdicts, latency, output bytes, redaction flags, cert thumbprint, and
  chained `prevHash` -> `entryHash` digests. A call is refused when the log cannot be written, and when the
  entry fails after the call was made, its answer is withheld and the agent is told not to repeat it.
  Verify offline any time:

  ```powershell
  certapi mcp --verify-audit .\mcp-audit.jsonl
  ```

- **Redacted session replay capture (`--record-cassette <file.certsnap>`)** — Operator-pinned replay
  archive recording live HTTP exchanges with secrets stripped by default so teams can replay an
  agent's exact API session later with `certapi twin --cassette`. It holds every request, as it was sent,
  of `send_request`, `run_saved`, `run_chain`, `diff_known_good`, `sse_read`, `cors_check` and the GraphQL
  tools, and the first sample of each side of `diff_env`. `ws_exchange`, `doctor`, `security_audit` and
  `cert_health` are not recorded.

## Loopback Streamable HTTP transport (`--http <port>`)

To serve HTTP-native MCP clients or share one pinned certificate across multiple local tools without
administrator privileges:

```powershell
$env:CERTAPI_MCP_TOKEN = "replace-with-random-token"
certapi mcp --http 8833 --cert "CN=Agent Client" --allow api.corp --preset safe
```

Security controls enforced by `--http`:

- Binds strictly to `127.0.0.1` (never `0.0.0.0`; zero Windows URL-ACL reservations needed).
- Validates loopback `Host` headers (blocks DNS rebinding) and rejects cross-site `Origin` headers (`403`).
- Requires constant-time `Authorization: Bearer <token>` authentication on `/mcp` (auto-generates a
  256-bit token if neither `--http-token` nor `CERTAPI_MCP_TOKEN` is set).
- Supports both `application/json` and `Accept: text/event-stream` SSE responses, `Mcp-Session-Id`
  tracking, `202 Accepted` notifications, and `GET /mcp/health`.

Several clients can share one server. Each gets a session of its own, and one that ends its session ends
no other. Tool calls take turns, because they share the workspace and the
certificate; `initialize`, `ping`, `tools/list` and `notifications/cancelled` are answered at once, also
while a tool runs. Cancelling a call, or closing the connection it was sent on, ends that call and lets the
next one start. A cancellation counts for the client program (`User-Agent`) that sent the call.

## Options

| Option | Purpose |
|---|---|
| `--cert <thumb\|subject>` | Pin a Windows-store client certificate for all tools |
| `--cert-file` / `--cert-password` / `--key-file` / `-E` | Pin a certificate from a file instead |
| `--store <location>` | `CurrentUser` (default) or `LocalMachine` |
| `--cert-issuer <name>` / `--cert-serial <hex>` / `--cert-pin <pin>` | Narrow store selection or supply smart-card/HSM PIN (`CERTAPI_CERT_PIN`) |
| `--allow <host>` / `--allow-any` | Restrict upstream hosts (repeatable) or explicitly allow any host |
| `--preset safe` | Enable `--read-only --redact-pii --summarize-above 16k --max-calls 100` |
| `--read-only` | Restrict all tools to read-only operations (also active under `--safe-mode`) |
| `--allow-path <glob>` / `--deny-path <glob>` | Canonicalized path-glob filtering (deny wins; blocks traversal/encoded slashes) |
| `--redact-pii` / `--redact-regex <regex>` | Pre-LLM DLP redaction across all tool, resource, prompt, and log outputs |
| `--summarize-above <size>` | Distill large JSON bodies into bounded handles for `query_response` |
| `--max-calls <n>` / `--rate-limit <n>` / `--budget-bytes <size>` | Session blast-radius circuit breakers |
| `--dry-run` | Enforce all policies and return redacted request previews without network I/O |
| `--audit-log <file>` / `--verify-audit <file>` | Hash-chained JSONL audit log and offline tamper verifier |
| `--record-cassette <file>` | Operator-pinned `.certsnap` replay cassette capturing redacted exchanges |
| `--http <port>` / `--http-token <tok>` | Loopback Streamable HTTP transport (`127.0.0.1:<port>/mcp`, `CERTAPI_MCP_TOKEN`) |
| `--self-check` | Verify cert, allowlist, policy, embedded handbook, and local JSON-RPC round-trip |
| `--cassette <file>` / `--openapi <file>` | Launch-pinned offline inputs for `cassette_inspect` and `export_sdk` |
| `--workspace <file>` / `--no-auto-token` | Read-only workspace snapshot and session token behavior |
| `--timeout <seconds>` / `--max-body <size>` / `--insecure` | Per-call deadline (default `100`), body cap (default `1m`), and TLS override |
| `--print-config <host>` | Emit host config for `claude`, `vscode`, `cursor`, `windsurf`, `zed`, `antigravity`, or `codex` |

Exit codes: `0` clean shutdown / intact audit / passing self-check, `1` failed verification/self-check, `2` usage error, `3` data error.

Next: [CLI Reference](21-CLI-Reference.md).
