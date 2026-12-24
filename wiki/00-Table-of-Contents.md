# 0. Table of Contents

Every page in this handbook, what each one is for, and — below — a way in by **task** when you
know what you want to do but not what it is called.

> New here? [Introduction](01-Introduction.md) → [Installation](02-Installation.md) →
> [Quick Start](03-Quick-Start.md), then come back and pick what you need.

---

## Getting started

| # | Page | What's on it |
|---|---|---|
| 1 | [Introduction](01-Introduction.md) | What this is, who it's for, and why it exists |
| 2 | [Installation](02-Installation.md) | Download, what each release file is for, requirements, first run, updating |
| 3 | [Quick Start](03-Quick-Start.md) | Your first authenticated request, in about two minutes |
| 4 | [Core Concepts](04-Concepts.md) | Certificates, mutual TLS, and the workspace model |
| 5 | [The Interface](05-The-Interface.md) | The command line and the terminal interface: which to use for what |

## Sending requests

| # | Page | What's on it |
|---|---|---|
| 6 | [Certificates & mTLS](06-Certificates-and-mTLS.md) | Picking a client certificate from the Windows store or a file |
| 7 | [Building Requests](07-Building-Requests.md) | Method, URL, query parameters, headers, bodies, file uploads |
| 8 | [Authentication](08-Authentication.md) | Auto, Bearer, Basic, Digest, AWS SigV4, HMAC, OAuth 2.0 (certificate client credentials too), Windows Integrated |
| 9 | [Environments & Variables](09-Environments-and-Variables.md) | `{{variable}}` values per environment, and `{{env:NAME}}` from the process environment |
| 10 | [Collections & Workspaces](10-Collections-and-History.md) | Saved requests in folders, and the workspaces that hold them |

## Beyond a single call

| # | Page | What's on it |
|---|---|---|
| 11 | [Testing & Assertions](11-Testing-and-Assertions.md) | Turning a collection into a pass/fail suite, and keeping the result |
| 12 | [Capturing Values](12-Capturing-Values.md) | Grabbing a token from one response for the next request — and chains |
| 13 | [Data-Driven Runs](13-Data-Driven-Runs.md) | Repeating a request once per row of a CSV or JSON dataset |
| 14 | [Endpoint Discovery](14-Endpoint-Discovery.md) | Probing a wordlist to map an undocumented API |
| 15 | [Live Streaming](15-Live-Streaming.md) | WebSocket, Server-Sent Events, SignalR and MQTT |
| 16 | [Response Views](16-Response-Views.md) | Body, headers, diagnostics, CORS, diff, rendered page, network trace |
| 26 | [Session Capture](26-Session-Capture.md) | Log in once and reuse that session: cookies, tokens, browser recordings |
| 27 | [Configuration](27-Configuration.md) | Profiles that carry the tedious half of every command line — and whole gateways |

## Tooling

| # | Page | What's on it |
|---|---|---|
| 17 | [Import & Export](17-Import-and-Export.md) | cURL, OpenAPI, Postman, Insomnia, WSDL, HAR — and markdown notes for a vault |
| 18 | [Mock Server](18-Mock-Server.md) | A local endpoint to fire requests at, including one that misbehaves on purpose |
| 19 | [Local Gateway](19-Local-Gateway.md) | `serve` — an mTLS front door, for one site or many, for apps that can't do client certificates |
| 20 | [MCP Server](20-MCP-Server.md) | DLP-safe MCP server (25 tools, prompts, Streamable HTTP, audit logs, offline wiki) for AI agents |
| 21 | [CLI Reference](21-CLI-Reference.md) | Every `certapi` command and option |

## Enterprise, diagnostics & automation

| # | Page | What's on it |
|---|---|---|
| 30 | [Security Audit & HTML Reports](30-Security-Audit-and-HTML-Reports.md) | `audit` (SARIF 2.1.0), `doctor --ja4` / PQ `X25519MLKEM768`, `--html-report`, and corporate `--safe-mode` |
| 31 | [Offline Auth Inspector & Cert Health](31-Offline-Auth-Inspector-and-Cert-Health.md) | Offline JWT/SAML/X.509/CRL/OCSP/ASN.1/SPNEGO/NTLM/OIDC decoder (`inspect`) and fleet expiry radar (`certs --health`) |
| 32 | [Git Workspaces & Cassettes](32-Git-Workspaces-and-Cassettes.md) | Plain-text Git folder workspaces (`workspace`) and time-travel `.certsnap` cassettes (`cassette`, `twin --cassette`) |
| 33 | [Contract Drift & GraphQL](33-Contract-Drift-and-GraphQL.md) | Staging-vs-production regression radar (`diff-env`) and first-class mTLS GraphQL client (`graphql`) |
| 34 | [Local PKI & Hardware Keys](34-Local-PKI-and-Hardware-Keys.md) | Local Root/Intermediate CA + OCSP/CRL (`pki`), direct PKCS#11 `C_Sign`, smart cards/TPM 2.0, and ETW `trace` |
| 35 | [High-Throughput Batch, Bench & SDKs](35-High-Throughput-Batch-Bench-and-SDKs.md) | Streaming `batch`, pipelined/H2 `bench`, `mock --fast`, typed `export sdk`, `export proto`, and portable Linux builds |

## Reference

| # | Page | What's on it |
|---|---|---|
| 28 | [Workspace Settings](28-Settings-and-Toggles.md) | Every setting a workspace stores: what it does, its default, and how to change it |
| 22 | [Keyboard Shortcuts](22-Keyboard-Shortcuts.md) | Keys in the terminal interface |
| 23 | [Troubleshooting](23-Troubleshooting.md) | Why can't I reach this? — and the tools that answer it |
| 24 | [FAQ](24-FAQ.md) | Short answers to the questions that come up most |
| 25 | [Building from Source](25-Building-from-Source.md) | Building, running the tests, and cutting a release |

---

## Find it by what you're trying to do

**"Which file on the Releases page should I download?"**
[Release asset use cases](02-Installation.md#release-asset-use-cases) explains what each release
file is for: `certapi.exe`, the zip, `msquic.dll`, the Scoop manifest, the SBOM, the offline
handbook, and the source archive.

**"It won't connect and I don't know why."**
[`certapi doctor`](23-Troubleshooting.md#start-here-certapi-doctor) makes the connection one stage
at a time and names the stage that broke — including the certificate authorities the server accepts
client certificates from, and whether the network is decrypting TLS in the middle.

**"It works in my browser but not here."**
Almost always the proxy: [`certapi proxy <url>`](23-Troubleshooting.md#it-works-in-my-browser-but-not-here)
shows which one this machine picks for that address, including one a PAC script chose.

**"I need to see what actually went over the wire."**
[`--trace`, `--wire` and `--frames`](23-Troubleshooting.md#watching-what-the-network-stack-actually-did---trace)
— the stack's own events, the plaintext bytes, and HTTP/2 framing. No driver, no administrator
rights.

**"Is it slow, and where?"**
[Reading the timings](23-Troubleshooting.md#its-slow--reading-the-timings) explains which of the
three measurements answers which question — and
[`certapi connections`](23-Troubleshooting.md#am-i-actually-reusing-connections--certapi-connections)
answers whether connection reuse is working at all.

**"What does this option actually do?"**
[CLI Reference](21-CLI-Reference.md) lists every option of every command with its default, and
[Workspace Settings](28-Settings-and-Toggles.md) does the same for what a workspace stores.

**"I have a `.pfx` / smart card / no certificate at all."**
[Certificates & mTLS](06-Certificates-and-mTLS.md) covers the store, files, and going without.

**"I want this to run in CI."**
[CLI Reference](21-CLI-Reference.md) for the commands and exit codes,
[Testing & Assertions](11-Testing-and-Assertions.md) for making a suite fail a build, and
[Configuration](27-Configuration.md) for keeping the command line short.

**"I already have this API described somewhere else."**
[Import & Export](17-Import-and-Export.md) reads cURL, OpenAPI, Postman, Insomnia, Bruno, WSDL and HAR,
and [`certapi call`](17-Import-and-Export.md#import-openapi--swagger) calls an OpenAPI operation by name.

**"I want a record I can keep or share."**
[Import & Export](17-Import-and-Export.md#export-to-markdown-notes-obsidian-logseq-a-docs-repo)
writes the workspace as linked markdown notes;
[Troubleshooting](23-Troubleshooting.md#keeping-a-diagnosis-doctor---md) keeps a diagnosis, and
[Testing & Assertions](11-Testing-and-Assertions.md#keeping-a-run---md) keeps a run.

**"Which certificate will this server accept?"**
[`certapi tls`](23-Troubleshooting.md#which-of-my-certificates-will-this-server-take) lists the CAs
it asks for, for any TLS service — not only HTTPS.

**"It's a web page or an app, not an API."**
[`certapi browse`](16-Response-Views.md#rendered-website) renders it with the certificate and saves
a screenshot, a PDF or the DOM; [`certapi crawl`](14-Endpoint-Discovery.md#crawling-a-site-instead)
checks every link, or keeps an offline copy.

**"The browser says CORS."**
[`certapi cors`](21-CLI-Reference.md#cors) sends the preflight and the request a browser would and
names the rule that fails; [`mock --cors`](18-Mock-Server.md#behaving-like-a-server-with-a-cors-policy)
is a server to test the front end against.

**"It isn't plain HTTP."**
[Live Streaming](15-Live-Streaming.md) covers WebSocket, Server-Sent Events, SignalR hubs and MQTT
brokers. For gRPC, [`serve --h2-listener`](21-CLI-Reference.md#serve) forwards another client's calls
with your certificate.

**"I need something to test against."**
[Mock Server](18-Mock-Server.md) — including expired certificates, wrong hostnames, slow responses
and failures on demand — or [Local PKI & Hardware Keys](34-Local-PKI-and-Hardware-Keys.md) for a
full local Root/Intermediate CA with live OCSP and CRL responders.

**"I need to inspect a JWT, SAML assertion, or certificate without pasting it online."**
[Offline Auth Inspector & Cert Health](31-Offline-Auth-Inspector-and-Cert-Health.md) covers
`certapi inspect` (100% offline) and `certapi certs --health` (local + remote expiry radar).

**"I need to review API collections in Git or share a redacted bug capture."**
[Git Workspaces & Cassettes](32-Git-Workspaces-and-Cassettes.md) covers `.http`/`.env` Git folder
workspaces (`certapi workspace`) and redacted `.certsnap` time-travel archives (`certapi cassette`).

**"I want to compare staging vs production or query a GraphQL API over mTLS."**
[Contract Drift & GraphQL](33-Contract-Drift-and-GraphQL.md) covers `certapi diff-env` and
`certapi graphql` (introspection, queries, WebSocket and SSE subscriptions).

**"I want an AI agent to diagnose an mTLS API safely without leaking secrets or mutating prod."**
[MCP Server](20-MCP-Server.md) covers `certapi mcp --preset safe`, DLP redaction, path globs,
circuit breakers, tamper-evident audit logs, loopback Streamable HTTP, and offline `certapi://wiki/*`
handbook resources.

**"I want this handbook in my Obsidian vault."**
[`certapi wiki export --obsidian`](21-CLI-Reference.md#wiki) writes every chapter into a folder with
the wikilinks and frontmatter a vault reads.

---

The CLI's own help (`certapi <command> --help`) is always the authoritative source for options; these
pages explain what they are for.
