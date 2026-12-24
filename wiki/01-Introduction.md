# 1. Introduction

**certapi** is a command-line API (application programming interface) client for Windows
whose reason to exist is one thing the mainstream tools handle poorly: **mutual TLS (Transport Layer
Security, or mTLS)**. It authenticates HTTP (Hypertext Transfer Protocol) requests with a client
certificate — either straight from the Windows certificate store or from a `.pfx`/`.pem` file — and
does it in every command, without you writing a line of code.

If you've ever needed to call an internal, certificate-protected API and found yourself fighting with
`curl` flags, PowerShell `Invoke-WebRequest` incantations, or a general-purpose client that treats
client certs as an afterthought — this is built for you.

## What it is

One program, `certapi.exe`, that you can use in two ways:

- **The command line** — 45 commands, built for the terminal, scripts, CI (continuous integration),
  and automation. Script-friendly exit codes; body to stdout, diagnostics to stderr.
- **The terminal interface** (`certapi tui`) — a full-screen view for sending one request at a time
  and reading the response.

They share one engine, the same certificate store, and the same on-disk workspace, so a request you
save is there in both.

## Who it's for

- **Engineers testing internal / enterprise APIs** protected by client certificates, private CAs
  (certificate authorities), or Windows Integrated Auth.
- **Security and platform teams** who need to prove an mTLS path works end to end, discover
  undocumented endpoints, or reach a cert-protected service from a tool that can't do mTLS.
- **CI pipelines** that need a saved suite of requests to pass/fail against real endpoints.
- **AI (artificial intelligence) agents** — via the built-in
  [MCP (Model Context Protocol) server](20-MCP-Server.md), an agent can make mTLS calls with a
  certificate you pin, bounded by an allowlist.

## Why not just use `curl` / Postman / Insomnia?

You can, and for public APIs they're fine. Where certapi pulls ahead:

- **Windows certificate store, first-class** — pick a cert by subject or thumbprint; no exporting
  keys to disk.
- **mTLS everywhere** — every feature (send, run, fuzz, stream, OAuth, gateway, mock) can present a
  client certificate.
- **Windows-native auth** — honors your machine proxy (WPAD/PAC — Web Proxy Auto-Discovery /
  proxy auto-configuration) with your Windows credentials, narrowed per host with a `--noproxy`
  bypass list when only part of your traffic should skip it, and supports
  [Windows Integrated Auth](08-Authentication.md) (Negotiate/NTLM — NT LAN Manager).
- **Connection diagnostics** — see the negotiated TLS version, cipher, whether your cert was actually
  presented, and the server's chain.
- **Self-contained** — a single native `.exe` that needs no .NET runtime. Nothing to install,
  portable on a locked-down machine.

## What's inside (the short list)

One-off and saved requests · environments & `{{variables}}` · response assertions ·
value capture & automatic bearer tokens · **OAuth 2.0** (client-credentials, password, refresh,
authorization-code + PKCE — Proof Key for Code Exchange — and device code) · **Windows Integrated Auth** · multipart
uploads · GraphQL · endpoint discovery (fuzzing) · **WebSocket & SSE (Server-Sent Events)**
streaming · a local **mock server** · a local **mTLS
gateway** · an **MCP server** · cURL / OpenAPI import & export · web pages rendered with the
certificate · network trace.

Each has its own chapter. Next: [Installation](02-Installation.md).
