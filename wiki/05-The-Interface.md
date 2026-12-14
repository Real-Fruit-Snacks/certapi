# 5. The Interface

A guided tour of the desktop app. (CLI (command-line interface) users can skip to the
[CLI Reference](21-CLI-Reference.md).)

## The title bar

Along the top, from left to right:

- **Toggle sidebar** (`Ctrl+H`) — show/hide the request-history sidebar.
- **CertAPI** — the app title.
- **Environment** — the active [environment](09-Environments-and-Variables.md) picker, plus **Edit** to
  manage environments and variables.
- **Switch theme** — switch between [light and dark](16-Response-Views.md#themes). Your choice
  is remembered.
- **? Help** (`F1`) — the built-in Help & Reference window.
- The window minimize / maximize / close controls.

## The request line

Use the first three rows to set up a request.

- **Base URL** — enter an optional base address. Use the trash button to forget a saved address.
- **Client cert** — choose a certificate to present or keep *No certificate*.
- **Method** — GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS.
- **URL** (Uniform Resource Locator) — the address. If you've saved a website as a base URL, the box
  becomes just the path after
  it. Type a `?query` and it splits into the Params grid.
- **Stream** — open the [WebSocket / SSE (Server-Sent Events) console](15-Live-Streaming.md) for this URL.
- **Cancel** — abort an in-flight request (`Esc`).
- **Send** (`Ctrl+Enter`) — go.
- **TIMEOUT** — per-request timeout in seconds.

## The request tabs

Beneath the request line:

| Tab | Purpose |
|---|---|
| **Params** | Query-string key/value grid |
| **Headers** | Request-header key/value grid (tick to include) |
| **Body** | Text body or a `multipart/form-data` form; see [Building Requests](07-Building-Requests.md) |
| **Auth** | Auth type: Auto, None, Bearer, Basic, Windows Integrated — plus **Get OAuth 2.0 token…** |
| **Capture** | Rules that save response values into `{{variables}}`; see [Capturing Values](12-Capturing-Values.md) |
| **Transport** | Proxy, revocation, redirects, decompression, HTTP version and retries for this request; see [Settings & Toggles](28-Settings-and-Toggles.md#transport) |
| **Tests** | Assertions that pass/fail the response; see [Testing & Assertions](11-Testing-and-Assertions.md) |

## The response panel

After you send, the lower panel fills in:

| Tab | Shows |
|---|---|
| **Pretty** | Syntax-highlighted JSON/XML (JavaScript Object Notation / Extensible Markup Language); hex for binary |
| **Raw** | The exact response bytes as text, with a **find** box |
| **Headers** | Response headers |
| **Diagnostics** | TLS (Transport Layer Security) version, cipher, whether your client cert was presented, the server chain |
| **Diff** | This response compared against a baseline: the saved request's known-good response, or a HAR file |
| **Rendered** | The URL loaded as a web page (with your certificate) |
| **Network** | A browser-style trace of every HTTP (Hypertext Transfer Protocol) call, including resources the Rendered view fetched |

The response toolbar has **Copy body**, and next to it **Copy as ▾** (turn the request into a cURL /
PowerShell / Python / C# snippet), plus **Save…**. Use the **pop-out** button to detach a view — or the whole panel — into its own window. See
[Response Views](16-Response-Views.md).

## Tabs and the sidebar

- **Request tabs** across the top let you keep several requests open at once (`Ctrl+T` new,
  `Ctrl+W` close). At the right of the tab strip sit **CORS…** ([checking
  CORS](16-Response-Views.md#checking-cors)), **Discover…** ([endpoint
  discovery](14-Endpoint-Discovery.md)), **Tools ▾** (**Connection Doctor…**, **Benchmark current
  request…**, **gRPC Client…**, **Inspect selected certificate…**, **Unlock smart-card PIN…**, and
  **Quick Jump** `Ctrl+K`), and **Import ▾** (cURL, OpenAPI, HAR, `.http`, Postman, Insomnia v4,
  WSDL, workspace import/export, and **Trusted certificates…**).
- The **sidebar** (`Ctrl+H`) holds **Collections** (your saved library), **History** (recent
  requests) and **Chains** (saved request sequences). See
  [Collections & History](10-Collections-and-History.md).

## The status bar

At the bottom: the status/result line, the **token chip** (appears when a bearer token is active for
the current website — click it to inspect or clear), **Capture session…** (log in to a site in a
browser and [capture its session](26-Session-Capture.md)), **Mock server…** (open the
[mock server console](18-Mock-Server.md)), and **Run Self-Test**.

Next: [Certificates & mTLS](06-Certificates-and-mTLS.md).
