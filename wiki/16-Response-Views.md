# 16. Response Views

Every way `certapi` shows you a response: the body, the headers, the connection behind it, what
changed since last time, and the page a browser would draw.

## The body and headers

`certapi send` writes the body to standard output and one line about the response to standard error,
so a pipe gets only the body. These options change what you see:

| Option | Shows |
|---|---|
| `--pretty` | JSON (JavaScript Object Notation) and XML (Extensible Markup Language) indented; binary as a hex dump |
| `--select <path>` | One JSON value, such as `data.items[0].id`; add `--raw` to drop the quotes around a string |
| `-i`, `--include` | The status line and headers, then the body |
| `-I`, `--head` | Sends HEAD and prints the status line and headers only |
| `-D <file>` | Writes the status line and headers to a file |
| `--json` | One JSON result with the status, timing, connection, headers and body |
| `--timing` | Where the time went: DNS, connect, TLS (Transport Layer Security), waiting, first byte, download |
| `-w <format>` | A line you describe, in curl's format, such as `%{http_code} %{time_total}` |
| `-q`, `--quiet` | Leaves out the line on standard error |

```powershell
certapi send https://api.example.com/orders --cert "CN=My Client" --pretty
certapi send https://api.example.com/orders --select "items[0].id" --raw
certapi send https://api.example.com/orders --include --timing
```

**A large body is shown in part on a console.** Text stops after the first 1 MB and a binary body's
hex dump covers its first 64 KB, with a note that says so. A body over 4 MB is shown as received,
without formatting. A file, a pipe and `-o -` always get the whole body.

## The connection

To see the server's certificate and chain, the TLS version and cipher, and whether your client
certificate was asked for, run [`certapi doctor`](23-Troubleshooting.md#start-here-certapi-doctor)
on the address. See also [Certificates & mTLS](06-Certificates-and-mTLS.md).

## Checking CORS

`certapi cors` checks a request the way a browser on another origin would, with the method, headers,
body and certificate you give it. CORS is Cross-Origin Resource Sharing: the rules that decide whether
a page on one site may read a response from another.

```powershell
certapi cors https://api.example.com/orders --origin https://app.example.com --cert "CN=svc" --credentials
certapi cors https://api.example.com/orders --origin https://app.example.com -X PUT -H "X-Api-Key: k"
```

It sends the preflight a browser would send (when one is needed), then the request with the `Origin`
header, follows each redirect as a browser does, and lists every rule that passed or failed, the
verdict, and the headers a script could read. It exits with code 1 when a browser would block the
request.

- **Several at once.** Repeat `--origin` and `-X`, or separate values with commas, to check a table
  of combinations.
- **Nothing is changed by default.** Methods other than GET and HEAD are only preflighted unless you
  add `--actual`. `--preflight-only` never sends the request itself. A request that needs no preflight
  and is not sent, such as a form POST without `--actual`, is not checked at all: `cors` says so and
  exits 1.
- **`--credentials`** checks the stricter rules for a page that sends cookies or a client certificate. A
  browser presents a client certificate only on such a request, so use it for an mTLS (mutual TLS)
  API (application programming interface).
- **`--audit`** tries the origins attackers use — any origin, `null`, look-alike domains, port and
  parser tricks, plain http, development localhost origins — and grades each one the server lets in.
- **`--suggest <framework>`** prints the server configuration that grants what was checked, for ASP.NET
  Core, nginx, Express, Spring, IIS, AWS API Gateway, Azure APIM, YARP, Cloudflare, Caddy, Traefik,
  Apache, FastAPI or Go.
- **`--diff <other-url>`** compares the policy of two servers, such as staging and production.
- **`--from-har <file>`** checks every cross-origin request in a browser recording, and
  `--from-openapi <file>` every operation in an API description.

A `ws://` or `wss://` URL (Uniform Resource Locator) is checked as a WebSocket: which origins the
server accepts a handshake from, and with `--audit`, whether any site could open the socket.

For a quick look during an ordinary request, `certapi send --origin https://app.example.com` sends the
`Origin` header and says whether a page there could read the response. Every option is in the
[CLI Reference](21-CLI-Reference.md#cors).

## Diff

An assertion checks what you thought to check. A **diff** answers the other question: did anything
change at all? It compares the response you just got against a baseline and lists the differences —
the status, each header, and each value in the body:

```powershell
certapi send https://api.example.com/orders --diff known-good
certapi send https://api.example.com/orders --diff session.har --diff-fail
```

The baseline is one of these:

- **`known-good`** — the last 2xx response of the matching saved request. `certapi run` records it
  automatically (and caps it at 1 MiB, so the workspace doesn't grow without limit).
- **A `.har` file** — a response recorded in an HTTP (Hypertext Transfer Protocol) Archive.
- **A `.json` file** — a response saved with `certapi send … --json > before.json`.

How the body is compared depends on what the body is:

| Both sides | Comparison |
|---|---|
| JSON | Structural — each changed path is named (`data.items[0].id`) as added, removed, changed, or type-changed, with arrays compared by index. |
| Text, not JSON | A one-line summary: the lines and bytes on each side. |
| Binary (either side) | Size and equality only — it doesn't pretend to diff a PDF. |

Headers that change on every response are ignored by default, or a real difference would drown in
them: `Date`, `Set-Cookie`, `ETag`, `Age`, `X-Request-Id`, `X-Correlation-Id`, and `Server-Timing`.
Add more with `--diff-ignore-header`, and skip a part of the body with `--diff-ignore`.

`--diff-fail` makes the command exit with code 1 on any difference, to fail a build.
`certapi run --diff-har session.har` replays a captured session and passes an entry only when its
response is identical to the recorded one. See the [CLI Reference](21-CLI-Reference.md#send).

## Rendered website

`certapi browse` loads a URL as a real web page instead of raw text — useful when the target is a
site, not an API. Every resource the page fetches (document, styles, scripts, images, background
requests) is loaded with **your client certificate**, so a certificate-protected site renders fully.
It uses the Windows WebView2 runtime, which Windows 10 and 11 include.

You choose what to keep: a screenshot (`--screenshot`, `--full-page`), a PDF (`--pdf`), the page's
HTML (Hypertext Markup Language) after its scripts ran (`--html`), or the value of a script
(`--script`). `--wait-for <selector>` waits for a single-page app to finish drawing, and `--show` opens
the browser window while it loads:

```powershell
certapi browse https://portal.corp/dashboard --cert "CN=me" --wait-for "#chart svg" --screenshot dash.png --full-page
certapi browse https://portal.corp/report --cert "CN=me" --pdf report.pdf
```

## Network trace

Three options show what happened on the network, from the outside in:

- **`certapi browse -v`** lists each request a page made.
- **`certapi send --har <file>`** saves the request, the response and every redirect hop as a HAR (HTTP
  Archive) file, which any browser's developer tools can open. Credentials in headers, addresses and
  request bodies are redacted unless you add `--har-include-secrets`.
- **`--trace`** works on any command and reports what the network stack did: name lookup, connection
  and TLS handshake. For the exact bytes of one exchange, use `--wire`, or `--frames` for HTTP/2 frames.

```powershell
certapi browse https://portal.corp/dashboard --cert "CN=me" -v
certapi send https://api.example.com/orders --har orders.har
certapi send https://api.example.com/orders --trace
```

## Saving and copying

- **Save the body** with `-o <file>`, including binary, or `-O` to name the file after the last part
  of the URL. `-C -` resumes a download that stopped.
- **Copy the body** by piping it: `certapi send <url> -q | clip`.
- **Turn a saved request into code** — curl, PowerShell, Python or C# — with
  [`certapi export code`](17-Import-and-Export.md#export-as-code-snippets).

Next: [Import & Export](17-Import-and-Export.md).
