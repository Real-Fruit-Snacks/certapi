# 33. Contract Drift & GraphQL

Modern enterprise APIs rarely break all at once — fields disappear between staging and production,
CORS headers drop on one microservice, TLS downgrades after a load-balancer change, or a GraphQL
schema evolves silently. `certapi diff-env` catches cross-environment regressions before cutover,
and `certapi graphql` provides a dedicated mTLS GraphQL client for introspection, queries, and live
subscriptions.

## Cross-environment contract drift (`certapi diff-env`)

`certapi diff-env` runs the same set of operations against a **Left** baseline environment and a
**Right** candidate environment — from a workspace collection, an OpenAPI 3.x / Swagger 2.0 JSON
specification, or explicit paths — and classifies every difference:

- **Breaking:** HTTP status class change (`2xx` to `4xx`/`5xx`), removed JSON fields, JSON type
  flips, OpenAPI `$ref` schema violations, dropped CORS `Access-Control-Allow-Origin` headers, or
  TLS/scheme downgrades (`Tls13` to `Tls12`, `https` to `http`).
- **Warning:** Same-class status change, newly added JSON fields, non-volatile header drift, or p99
  latency regressions exceeding `--max-latency-ratio` (when `--samples >= 3`).
- **Info:** Value differences in non-ignored fields.

Non-idempotent methods (`POST`, `PUT`, `PATCH`, `DELETE`) and `TRACE` are **skipped by default** unless you
pass `--include-mutations` (always blocked under `--safe-mode`). A path or a method of an OpenAPI
document that cannot be compared is named in a warning.

### Common `diff-env` workflows

```powershell
# Compare two workspace environments (Staging vs Prod) using a Git workspace folder
certapi diff-env --left Staging --right Prod --workspace .\api-workspace

# Compare every GET operation in an OpenAPI spec between v1 and v2 hosts, failing CI on breaking drift
certapi diff-env --openapi .\spec.json --left-url https://v1.corp --right-url https://v2.corp --fail-on breaking

# Use separate client certificates per environment and export JUnit + HTML reports
certapi diff-env --paths /health,/v1/orders `
  --left-url https://staging.corp --left-cert "CN=Staging Client" `
  --right-url https://prod.corp --right-cert "CN=Prod Client" `
  --samples 5 --max-latency-ratio 2.0 --junit drift.xml --html-report drift.html

# Ignore volatile timestamps/request IDs and emit GitHub Actions annotations
certapi diff-env --left Staging --right Prod --ignore-path "meta.requestId" --ignore-header "X-Trace-Id" --github-annotations
```

Exit codes: `0` parity (or below `--fail-on` threshold), `1` drift meets `--fail-on`, `2` usage or
`--safe-mode` block, `3` unreadable spec/workspace.

## First-class GraphQL client (`certapi graphql`)

`certapi graphql` speaks GraphQL directly over mutual TLS across three subcommands: `introspect`,
`query`, and `subscribe`.

### Schema introspection

```powershell
# Print a concise schema summary (types, queries, mutations, subscriptions)
certapi graphql introspect https://api.corp/graphql --cert "CN=My Client"

# Export full GraphQL Schema Definition Language (SDL) to disk
certapi graphql introspect https://api.corp/graphql --cert "CN=My Client" --sdl --out schema.graphql
```

### Queries and mutations

Pass the query inline, from a file (`@query.graphql`), or from stdin (`@-`), with optional variables
(`--variables`), operation name (`--operation`), and dot/bracket JSON path extraction (`--select`):

```powershell
# Inline query with field extraction for shell pipelines
certapi graphql query https://api.corp/graphql "query { me { id name } }" --cert "CN=My Client" --select data.me.name

# Query from file with typed variables file and machine-readable JSON output
certapi graphql query https://api.corp/graphql @get-order.graphql --variables @vars.json --operation GetOrder --json

# Read query document from stdin under --safe-mode (mutations are refused with exit 2)
Get-Content .\query.graphql | certapi --safe-mode graphql query https://api.corp/graphql @- --cert "CN=My Client"
```

### Live subscriptions (WebSocket and SSE)

`certapi graphql subscribe` supports both RFC `graphql-transport-ws` over WebSocket (`ws://` / `wss://`)
and GraphQL-over-SSE (`http://` / `https://`):

```powershell
# Subscribe over graphql-transport-ws and stop after 5 events
certapi graphql subscribe wss://api.corp/graphql "subscription { alerts { id severity } }" `
  --protocol ws --cert "CN=My Client" --max-events 5 --json

# Subscribe over GraphQL-over-SSE with a 30-second deadline
certapi graphql subscribe https://api.corp/graphql "subscription { ticks { price } }" `
  --protocol sse --cert "CN=My Client" --max-events 3 --timeout 30
```

Over SSE a redirect is followed only on the same origin (scheme, host and port), or from http to https
on the same host; one to another origin is refused, because the headers and the client certificate
would go with it. `--no-redirect`, `--max-redirs` and `--show-redirects` apply. Over a WebSocket no
redirect is followed. A subscription is read over HTTP/1.1, so `--http2` and `--http3` are refused.

Under `--safe-mode`, `introspect` and read-only `query` operations succeed, while GraphQL mutations
and subscriptions are blocked with exit code `2`.

Next: [Local PKI & Hardware Keys](34-Local-PKI-and-Hardware-Keys.md).
