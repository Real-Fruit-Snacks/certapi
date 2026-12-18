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
| 2 | [Installation](02-Installation.md) | Download, release asset use cases, requirements, first run — nothing to install |
| 3 | [Quick Start](03-Quick-Start.md) | Your first authenticated request, in about two minutes |
| 4 | [Core Concepts](04-Concepts.md) | Certificates, mutual TLS, and the workspace model |
| 5 | [The Interface](05-The-Interface.md) | A guided tour of the desktop application |

## Sending requests

| # | Page | What's on it |
|---|---|---|
| 6 | [Certificates & mTLS](06-Certificates-and-mTLS.md) | Picking a client certificate from the Windows store or a file |
| 7 | [Building Requests](07-Building-Requests.md) | Method, URL, query parameters, headers, bodies, file uploads |
| 8 | [Authentication](08-Authentication.md) | Auto, Bearer, Basic, Digest, AWS SigV4, HMAC, OAuth 2.0 (certificate client credentials too), Windows Integrated |
| 9 | [Environments & Variables](09-Environments-and-Variables.md) | `{{variable}}` values per environment, and `{{env:NAME}}` from the process environment |
| 10 | [Collections & History](10-Collections-and-History.md) | Saving requests into folders, and what was sent before |

## Beyond a single call

| # | Page | What's on it |
|---|---|---|
| 11 | [Testing & Assertions](11-Testing-and-Assertions.md) | Turning a collection into a pass/fail suite, and keeping the result |
| 12 | [Capturing Values](12-Capturing-Values.md) | Grabbing a token from one response for the next request — and chains |
| 13 | [Data-Driven Runs](13-Data-Driven-Runs.md) | Repeating a request once per row of a CSV or JSON dataset |
| 14 | [Endpoint Discovery](14-Endpoint-Discovery.md) | Probing a wordlist to map an undocumented API |
| 15 | [Live Streaming](15-Live-Streaming.md) | WebSocket, Server-Sent Events, SignalR and MQTT |
| 16 | [Response Views](16-Response-Views.md) | Pretty, Raw, Headers, Diagnostics, Diff, Rendered, Network |
| 26 | [Session Capture](26-Session-Capture.md) | Log in once in a browser, reuse that session here |
| 27 | [Configuration](27-Configuration.md) | Profiles that carry the tedious half of every command line — and whole gateways |

## Tooling

| # | Page | What's on it |
|---|---|---|
| 17 | [Import & Export](17-Import-and-Export.md) | cURL, OpenAPI, Postman, Insomnia, WSDL, HAR — and markdown notes for a vault |
| 18 | [Mock Server](18-Mock-Server.md) | A local endpoint to fire requests at, including one that misbehaves on purpose |
| 19 | [Local Gateway](19-Local-Gateway.md) | `serve` — an mTLS front door, for one site or many, for apps that can't do client certificates |
| 20 | [MCP Server](20-MCP-Server.md) | DLP-safe MCP server (27 tools, prompts, Streamable HTTP, audit logs, offline wiki) for AI agents |
| 21 | [CLI Reference](21-CLI-Reference.md) | Every `certapi` command and option |

## Enterprise, diagnostics & automation

| # | Page | What's on it |
|---|---|---|
| 29 | [CertAPI Studio](29-Certapi-Studio.md) | Embedded 10-panel Cyclorama Dawn web workbench (`certapi ui` / `certapi-studio.cmd`), WAL search, and security model |
| 30 | [Security Audit & HTML Reports](30-Security-Audit-and-HTML-Reports.md) | `audit` (SARIF 2.1.0), `doctor --ja4` / PQ `X25519MLKEM768`, `--html-report`, and corporate `--safe-mode` |
| 31 | [Offline Auth Inspector & Cert Health](31-Offline-Auth-Inspector-and-Cert-Health.md) | Offline JWT/SAML/X.509/CRL/OCSP/ASN.1/SPNEGO/NTLM/OIDC decoder (`inspect`) and fleet expiry radar (`certs --health`) |
| 32 | [Git Workspaces & Cassettes](32-Git-Workspaces-and-Cassettes.md) | Plain-text Git folder workspaces (`workspace`) and time-travel `.certsnap` cassettes (`cassette`, `twin --cassette`) |
| 33 | [Contract Drift & GraphQL](33-Contract-Drift-and-GraphQL.md) | Staging-vs-production regression radar (`diff-env`) and first-class mTLS GraphQL client (`graphql`) |
| 34 | [Local PKI & Hardware Keys](34-Local-PKI-and-Hardware-Keys.md) | Local Root/Intermediate CA + OCSP/CRL (`pki`), direct PKCS#11 `C_Sign`, smart cards/TPM 2.0, and ETW `trace` |
| 35 | [High-Throughput Batch, Bench & SDKs](35-High-Throughput-Batch-Bench-and-SDKs.md) | Streaming `batch`, pipelined/H2 `bench`, `mock --fast`, typed `export sdk`, `export proto`, and portable Linux builds |
| 36 | [Obsidian Plugin](36-Obsidian-Plugin.md) | Desktop-only Cyclorama Dawn Obsidian plugin zip: 7 live Markdown blocks, concentric Doctor seal, runbook runner, live triage, offline handbook sync, and MCP control center |

## Reference

| # | Page | What's on it |
|---|---|---|
| 28 | [Settings & Toggles](28-Settings-and-Toggles.md) | Every control in the app: what it does, its default, whether it is remembered |
| 22 | [Keyboard Shortcuts](22-Keyboard-Shortcuts.md) | Every shortcut in the app |
| 23 | [Troubleshooting](23-Troubleshooting.md) | Why can't I reach this? — and the tools that answer it |
| 24 | [FAQ](24-FAQ.md) | Short answers to the questions that come up most |
| 25 | [Building from Source](25-Building-from-Source.md) | Building, running the tests, and cutting a release |

---

## Find it by what you're trying to do

**"Which file on the Releases page should I download?"**
[Release asset use cases](02-Installation.md#release-asset-use-cases) explains what each release
file is for and when to choose the desktop exe, standalone CLI, Native AOT zip, ReadyToRun zip,
`msquic.dll`, Scoop manifest, SBOM, offline wiki bundle, source archive, or offline dev kit.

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

**"What does this checkbox actually do?"**
[Settings & Toggles](28-Settings-and-Toggles.md) lists every control in the app with its default,
and [CLI Reference](21-CLI-Reference.md) does the same for every command-line option.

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
brokers; [`grpc`](21-CLI-Reference.md#grpc) does gRPC, gRPC-Web included.

**"I need something to test against."**
[Mock Server](18-Mock-Server.md) — including expired certificates, wrong hostnames, slow responses
and failures on demand — or [Local PKI & Hardware Keys](34-Local-PKI-and-Hardware-Keys.md) for a
full local Root/Intermediate CA with live OCSP and CRL responders.

**"I want a visual workbench without installing the desktop app."**
[CertAPI Studio](29-Certapi-Studio.md) (`certapi ui` / `certapi-studio.cmd`) runs a 10-panel
local web workbench right out of `certapi.exe` with zero external dependencies.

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

**"I want executable mTLS runbooks, Doctor seals, and offline auth decoding inside Obsidian."**
[Obsidian Plugin](36-Obsidian-Plugin.md) covers `certapi-<version>-obsidian-plugin.zip`, the 7 live
code blocks, frontmatter binding, whole-note runbook runner, live triage tree, offline handbook sync
(`certapi wiki export --obsidian`), and vault-scoped MCP control center.

---

The CLI's own help (`certapi <command> --help`) is always the authoritative source for options; these
pages explain what they are for.
