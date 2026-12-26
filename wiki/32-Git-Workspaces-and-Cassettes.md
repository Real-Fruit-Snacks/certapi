# 32. Git Workspaces & Cassettes

`certapi` supports two workflows designed for team collaboration and deterministic debugging:
**Git-native plain-text folder workspaces** (`certapi workspace`) for clean pull-request diffs, and
**self-contained `.certsnap` time-travel cassettes** (`certapi cassette`) for sharing, diffing, and
replaying real mTLS API exchanges offline.

## Git-native folder workspaces (`certapi workspace`)

By default, certapi stores everything in `%AppData%\CertApiTester\state.json`. When a
team wants to version collections, chains, and environments in Git, `certapi workspace` converts a
workspace into a clean directory layout. It is also how you edit saved requests, tests, chains, and
environments by hand:

```text
api-workspace/
  certapi-workspace.json       # Workspace metadata and active environment pointer
  .gitignore                   # Automatically ignores .env.local and the history log
  .env.local                   # Local DPAPI-encrypted secrets (gitignored, never tracked)
  collections/
    orders/
      get-order.http           # Plain-text HTTP request + assertions + captures
  chains/
    checkout.chain.json        # Ordered request chains
  environments/
    staging.env                # Non-secret environment variables (tracked in Git)
    prod.env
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
certapi workspace export-dir .\public-copy --workspace .\suite.json --strip-secrets

# Inspect folder health, request counts, secret safety, and .gitignore status
certapi workspace status .\api-workspace --json

# Add a teammate's Git folder to your workspace file
certapi workspace import-dir .\api-workspace --workspace .\suite.json
```

Every CLI command that takes `--workspace <path>` (such as `run`, `bench`, `diff-env`, `send`, and
`cassette`) accepts a folder workspace path directly. Under `--safe-mode`, `workspace status` remains
allowed while `init`, `export-dir`, and `import-dir` exit `2`.

### Exporting and importing

Without `--workspace`, `export-dir` reads your live workspace and `import-dir` writes to it.

`import-dir` adds the folder to what is there. A request, folder, chain, or environment that both have
(the same id, or the same name in the same place) is updated; everything only you have stays. So do your
secrets: where the folder leaves one out, your own value is kept, and the command names the requests it
did that for. If a request with a secret of yours now goes to another host, also because a variable in
its address changed, a warning says so; the same when it now accepts any server certificate or uses
another proxy. That goes for a request or an environment that only the folder has as well, and for a
client certificate and a variable of your system (`{{env:NAME}}`), if one of your requests sent it before.
A secret that your workspace holds is named even if nothing has sent it yet. `--replace` throws your collections, chains, and environments away first.

Server certificates that the folder [pins](21-CLI-Reference.md#trust) and you do not are named and left
out, because a pin makes certapi trust that certificate. If you trust them too, import with
`--trust-pins`.

`export-dir` makes the folder hold what the source holds: a request you deleted in the source is deleted
from the folder too, and the command names it. The export is refused when it would write over another
workspace, or delete a file that somebody added to the folder by hand. Take those over first with
`import-dir`, export to another folder, or pass `--force`. `--strip-secrets` needs `--force` where it
would delete an `.env.local`.

### The request file

Each saved request is one `.http` file under `collections/`, and each folder there is a folder in the
collection. Lines starting with `# @` describe the request; then come the request line, the headers, a
blank line, and the body:

```http
# @name Create order
# @certapi.id create-order
# @certapi.certThumbprint 4A8823F1C0E1...
# @certapi.auth.type Bearer
# @certapi.auth.secretRef {{token}}
# @certapi.timeout 30
# @certapi.assertion {"target":0,"op":0,"value":"201"}
# @certapi.assertion {"target":3,"path":"data.id","op":4}
# @certapi.capture {"variable":"orderId","source":0,"path":"data.id"}
POST https://{{host}}/v1/orders
Accept: application/json

{"sku":"A-100","quantity":2}
```

Run it as `certapi run "<folder>/Create order" --workspace .\api-workspace --env staging`.

| Line | What it sets |
|---|---|
| `# @name <name>` | The request's name (the file's name when left out) |
| `# @certapi.id <id>` | The id a [chain](#the-chain-file) refers to. Any text that is unique in the workspace |
| `# @certapi.order <n>` | Its place among its siblings |
| `# @certapi.certThumbprint <thumbprint>` | The client certificate, from the Windows store |
| `# @certapi.ignoreServerCert true` | Accept any server certificate, as `--insecure` does |
| `# @certapi.timeout <seconds>` | The timeout (default 100) |
| `# @certapi.contentType <type>` | The body's content type (default `application/json`; `(none)` sends none) |
| `# @certapi.body-eol crlf` | Send the body with CRLF line ends; without it they are LF. A body that mixes the two is kept with LF, and the save says so |
| `# @certapi.auth.type <type>` | `Auto` (default), `None`, `Bearer`, `Basic`, `Windows`, `Digest`, `AwsSigV4`, or `Hmac`. See [Authentication](08-Authentication.md) |
| `# @certapi.auth.user <user>` | The user name, AWS access key id, or HMAC key id |
| `# @certapi.auth.secretRef {{variable}}` | The variable that holds the token, password, or secret |
| `# @certapi.auth.scope <scope>` | AWS: `region/service`. HMAC: the signing settings as JSON |
| `# @certapi.assertion {…}` | One [assertion](#assertions-and-captures); repeat the line for more |
| `# @certapi.capture {…}` | One [capture rule](#assertions-and-captures); repeat the line for more |
| `# @certapi.transport {…}` | [Transport settings](#transport-settings) |
| `# @certapi.multipart true` | Send a `multipart/form-data` body made of the parts below |
| `# @certapi.formPart {"name":"file","isFile":true,"value":"C:\\data\\report.pdf"}` | One part of that body; `isFile` makes `value` a path. `contentType` and `fileName` set the part's own type and the name it is sent under |

`certapi workspace export-dir` writes these lines for you, so the quickest way to see the form of one
is to export a request that has it. It also writes some that only help it to put the file back together
(`# @certapi.baseUrl`, `rawPath`, `param`); when you edit the request line, the request line counts.

A file holds one request. A second `###` request in it is an error that names the line;
`certapi import http <file>` splits such a file into separate requests. When a body itself contains
a `###` line followed by a request line, put `# @certapi.literalBody true` above the request.

A request names its own address and certificate. The default address and certificate that older
versions could save on a collection folder (`defaultBaseUrl` and `defaultCertThumbprint` in the
manifest) are kept, but `run` does not fill them in for the requests of that folder.

### What a save changes

certapi writes to the folder when you import, capture, or pin something. It changes only the files
whose content changed: the others keep their names, their place, and their comments, and a changed
variable changes one line of its `.env` file. It deletes a file only when the request, chain, or
environment that came from it is gone.

### Assertions and captures

Assertions and captures are JSON objects on one line. `target`, `op`, and `source` are numbers:

| Number | `target`: what to check | `op`: how to compare |
|---|---|---|
| 0 | Status | Equals |
| 1 | Time, in milliseconds | Not equals |
| 2 | Header (its name in `path`) | Contains |
| 3 | Body (a JSON path in `path`) | Matches a regular expression |
| 4 | Body text | Exists |
| 5 | CORS (the page's origin in `path`) | Does not exist |
| 6 | | Less than |
| 7 | | Greater than |
| 8 | | Matches the JSON Schema in `value` |

A capture's `source` is `0` for the body (a JSON path in `path`) or `1` for a header (its name in
`path`); `variable` is the name to save the value under. Add `"enabled":false` to either to keep a
rule without using it. [Testing & Assertions](11-Testing-and-Assertions.md) and
[Capturing Values](12-Capturing-Values.md) explain what the rules do.

### Transport settings

`# @certapi.transport` holds the request's connection settings as one JSON object. Write only what you
want to change:

```http
# @certapi.transport {"proxy":1,"followRedirects":false,"version":2,"retries":3}
GET https://{{host}}/v1/orders
```

| Key | Default | What it sets |
|---|---|---|
| `proxy` | `0` | `0` the machine's proxy, `1` no proxy, `2` the one in `proxyUrl` |
| `proxyUrl`, `proxyUser` | none | The proxy's address and user name |
| `noProxy` | none | Hosts that skip the proxy, comma-separated |
| `followRedirects`, `maxRedirects` | `true`, `20` | Whether to follow redirects, and how many |
| `decompress` | `true` | Decompress the response body |
| `version` | `0` | `0` negotiate, `1` HTTP/1.1, `2` HTTP/2, `3` HTTP/3 |
| `retries` | `0` | How many times to retry a failed request |
| `retryOn` | `"429,502,503,504"` | The statuses that earn a retry |
| `retryDelayMs` | `500` | The first wait between tries; it doubles each time |
| `retryOnTransportError` | `true` | Also retry connection failures and timeouts |
| `honorRetryAfter` | `true` | Follow the server's `Retry-After` |
| `retryUnsafeMethods` | `false` | Also retry POST and PATCH |
| `revocation` | `0` | `0` no check, `1` offline, `2` online. See [revocation](06-Certificates-and-mTLS.md#checking-for-revocation) |
| `revocationStrict` | `false` | Fail when the revocation status can't be determined |

### The chain file

A `chains/<name>.chain.json` file lists the ids of the requests to run, in order:

```json
{
  "name": "checkout",
  "environmentName": "Checkout run",
  "steps": [
    { "requestId": "login" },
    { "requestId": "create-order" },
    { "requestId": "cancel-order", "stopOnFailure": false }
  ]
}
```

`environmentName` is the environment the chain's captures are written into; it is created on first
use. A step stops the chain when it fails unless `stopOnFailure` is `false`. See
[Request chains](12-Capturing-Values.md#request-chains-the-explicit-form).

### Secrets in a folder workspace

No tracked file holds a secret. A secret variable's line in the `.env` file reads `KEY={{secret}}`, and
the value sits in `.env.local`, encrypted for your Windows user. Each person who clones the folder
has their own `.env.local`, so a teammate's values are never in the repository.

`export-dir` and `import-dir` move the values for you, and a [captured](12-Capturing-Values.md) value
is stored this way too. To add one by hand, write it into `.env.local` under `env/<environment>/<name>`;
certapi reads it as it is, and encrypts it the next time it saves the folder:

```json
{
  "schemaVersion": 1,
  "secrets": { "env/staging/apiKey": "the value" }
}
```

A credential in a request is stored the same way. The `.http` file shows `{{secret}}` in place of a header
or parameter value and `REDACTED` inside an address or a body, and certapi fills in the stored value by
the name it goes by: the header, the parameter, or the field. The file always counts first, so you can
edit everything else in it, move lines, or type a new value over the placeholder; the next save moves
that value into `.env.local`. If a value is missing, as in a fresh clone, certapi says which file and field
needs one, and `certapi workspace status` lists them.

Entries another Windows user encrypted, and entries of files that are on another branch, stay in
`.env.local` as they are. If the file itself is damaged, certapi stops before saving instead of replacing it.
If another program keeps it locked for more than a second, certapi stops (exit 3) instead of sending a
request without its secrets.

Which names count as a credential can grow with a release. A value of such a name that a tracked file
still shows goes on working, and the next save moves it into `.env.local`; it stays in the history of
the repository, so change it at the server if that matters, and tell your teammates to enter it.

For a credential that should not be stored at all, write `{{env:NAME}}` and
keep it in an [environment variable](09-Environments-and-Variables.md#secrets-that-are-never-stored-envname).

## Time-travel `.certsnap` cassettes (`certapi cassette`)

A `.certsnap` cassette is a versioned, GZip-compressed (or plain JSON with `--no-compress`) archive
capturing full request/response exchanges, TLS metadata, and SSE/WebSocket frames. Credentials across
URLs, headers, JSON/form bodies, and streaming frames are **redacted by default** unless you explicitly
opt in with `--include-secrets`. The character set of a body makes no difference (UTF-8, UTF-16,
Latin-1 and so on). A body that is not text, such as protobuf, is kept as it came, and `cassette record`
and `batch --cassette` say so: a credential in one is still there.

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

`cassette diff` compares exchanges with the same method, path and query, whatever their host, and lists
the ones that only one cassette has. `cassette replay` works for a browser's HAR too: it leaves out
entries that are not `http(s)`, and compares a recorded redirect with the redirect the server sends. With
`--base-url`, a redirect to the recorded host counts as the same when it leads to the new host instead. See
the [CLI Reference](21-CLI-Reference.md#cassette).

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
