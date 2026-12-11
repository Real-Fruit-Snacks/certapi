# 32. Git Workspaces & Cassettes

`certapi` supports two workflows designed for team collaboration and deterministic debugging:
**Git-native plain-text folder workspaces** (`certapi workspace`) for clean pull-request diffs, and
**self-contained `.certsnap` time-travel cassettes** (`certapi cassette`) for sharing, diffing, and
replaying real mTLS API exchanges offline.

## Git-native folder workspaces (`certapi workspace`)

By default, the desktop app and CLI store everything in `%AppData%\CertApiTester\state.json`. When a
team wants to version collections, chains, and environments in Git, `certapi workspace` converts a
workspace into a clean directory layout:

```text
api-workspace/
  certapi-workspace.json       # Workspace metadata and active environment pointer
  .gitignore                   # Automatically ignores .env.local
  collections/
    orders/
      get-order.http           # Plain-text HTTP request + assertions + captures
  chains/
    checkout.chain.json        # Ordered request chains
  environments/
    staging.env                # Non-secret environment variables (tracked in Git)
    prod.env
    .env.local                 # Local DPAPI-encrypted secrets (gitignored, never tracked)
```

Tracked files never contain plaintext secrets, stored response baselines (`KnownGood`), or captured
session tokens/cookies.

### Common workspace commands

```powershell
# Initialize a fresh Git-native workspace folder with a safe .gitignore
certapi workspace init .\api-workspace

# Export your current live state (or a workspace JSON file) into plain-text Git files
certapi workspace export-dir .\api-workspace --workspace .\suite.json

# Export strictly redacted tracked files without writing .env.local
certapi workspace export-dir .\api-workspace --strip-secrets

# Inspect folder health, request counts, secret safety, and .gitignore status
certapi workspace status .\api-workspace --json

# Import a teammate's Git folder back into your workspace file
certapi workspace import-dir .\api-workspace --workspace .\suite.json --replace
```

Every CLI command that takes `--workspace <path>` (such as `run`, `bench`, `diff-env`, `send`, and
`cassette`) accepts a folder workspace path directly. Under `--safe-mode`, `workspace status` remains
allowed while `init`, `export-dir`, and `import-dir` exit `2`.

## Time-travel `.certsnap` cassettes (`certapi cassette`)

A `.certsnap` cassette is a versioned, GZip-compressed (or plain JSON with `--no-compress`) archive
capturing full request/response exchanges, TLS metadata, and SSE/WebSocket frames. Credentials across
URLs, headers, JSON/form bodies, and streaming frames are **redacted by default** unless you explicitly
opt in with `--include-secrets`.

### Recording, inspecting, replaying, and diffing

```powershell
# Record one or more live mTLS endpoints into a redacted cassette
certapi cassette record smoke.certsnap --url https://api.corp/health --url https://api.corp/v1/me --cert "CN=My Client"

# Convert an existing HAR 1.2 recording into a .certsnap cassette
certapi cassette record session.certsnap --from-har capture.har

# Record directly from a streaming batch run
certapi batch urls.txt --cert "CN=My Client" --cassette batch-run.certsnap

# Inspect cassette metadata or a single entry by index
certapi cassette inspect smoke.certsnap
certapi cassette inspect smoke.certsnap --entry 0 --json

# Replay a cassette against a staging environment and fail CI on golden-master drift
certapi cassette replay smoke.certsnap --base-url https://staging.corp --cert "CN=Staging Client" --diff --fail-on-diff

# Diff two cassettes offline and write a standalone Cyclorama Dawn HTML diff report
certapi cassette diff baseline.certsnap candidate.certsnap --html-report cassette-diff.html

# Export a cassette back to standard HAR 1.2 for browser dev tools
certapi cassette export-har smoke.certsnap -o smoke.har
```

## Offline digital twin replay (`certapi twin --cassette`)

Turn any `.certsnap` cassette (optionally combined with an OpenAPI spec or HAR file) into a live local
HTTP/SSE/WebSocket server for offline frontend or integration testing:

```powershell
# Replay recorded HTTP, SSE, and WebSocket traffic locally on port 8899
certapi twin --cassette .\smoke.certsnap --port 8899

# Combine OpenAPI schema synthesis with cassette recordings and deterministic chaos faults
certapi twin --openapi .\api.json --cassette .\smoke.certsnap --chaos-rate 0.05 --seed 42 --port 8899
```

Next: [Contract Drift & GraphQL](33-Contract-Drift-and-GraphQL.md).
