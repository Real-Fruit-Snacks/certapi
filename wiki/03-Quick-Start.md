# 3. Quick Start

Two minutes to your first request.

## Send a request

```powershell
# A plain GET
certapi send https://api.github.com/zen

# With a client certificate from the Windows store (by subject or thumbprint)
certapi send https://internal.corp/api/health --cert "CN=My Client"

# POST some JSON and pretty-print the reply
certapi send https://api.example.com/users -X POST -d '{"name":"Ada"}' --pretty
```

In **Windows PowerShell 5.1**, the one that comes with Windows, write the JSON as `'{\"name\":\"Ada\"}'`: it
takes plain double quotes out when it starts a program. Or put the JSON in a file and give `-d "@body.json"`,
which works in every shell. PowerShell 7.3 and later passes the text on as you typed it.

The response body goes to **stdout**; the status/timing line and any notes go to **stderr**, so you
can pipe the body cleanly:

```powershell
certapi send https://api.example.com/users | ConvertFrom-Json
```

Windows PowerShell 5.1 garbles accents in such a pipe until it is told that both sides are UTF-8; see
[Text files, pipes and accents](21-CLI-Reference.md#text-files-pipes-and-accents) for the one line it takes.

Exit codes are script-friendly: **0** success, **1** transport failure, **2** usage error,
**3** data error. Add `--fail` to also exit 1 on HTTP (Hypertext Transfer Protocol) 4xx/5xx.

## Try it against the built-in mock

No real endpoint handy? Start the local [mock server](18-Mock-Server.md) and fire at it:

```powershell
certapi mock --port 8770
# in another terminal:
certapi send http://127.0.0.1:8770/anything -X POST -d '{"hi":1}'
```

The mock echoes your request back as JSON — method, path, query, headers, body. It also serves
`/status/<code>`, `/sse`, `/token`, and a WebSocket echo, so you can exercise nearly every feature
without leaving your machine.

## Prove mTLS works end-to-end

```powershell
certapi selftest
```

This stands up a throwaway mutual-TLS server in memory, generates a CA (certificate authority) +
server + client certificate,
makes one authenticated round-trip, and reports pass/fail — no real endpoint required.

Next: [Core Concepts](04-Concepts.md) to understand what's happening under the hood, or jump straight
to [Building Requests](07-Building-Requests.md).
