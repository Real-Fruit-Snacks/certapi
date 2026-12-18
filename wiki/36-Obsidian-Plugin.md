# 36. Obsidian Plugin

The **Certapi Obsidian Plugin** brings Windows Certificate Store mTLS requests, interactive
concentric Doctor seals, fleet certificate expiry radars, security posture audits, staging-vs-prod
contract drift checks, 100% offline JWT/SAML/X.509/SPNEGO decoding, `.certsnap` cassette replay,
live mTLS triage, offline handbook sync, and a vault-scoped MCP control center directly into
Obsidian Desktop — with zero npm runtime dependencies and zero administrator rights.

Because Electron's built-in TLS stack cannot sign handshakes using non-exportable Windows
Certificate Store keys or smart cards, the plugin stays a thin desktop-only shell
(`isDesktopOnly: true`) that invokes your local `certapi` binary via `child_process.execFile`
(explicit argv arrays, `windowsHide: true`, zero shell interpolation).

---

## Installation from the release zip

No separate repository, no `npm install`, and no internet connection are required.

1. Install `certapi.exe` (Windows) or portable `certapi` (Linux/macOS) and confirm it works:

   ```powershell
   certapi --version
   ```

2. Download `certapi-<version>-obsidian-plugin.zip` from the
   [Releases](02-Installation.md#download-recommended) page and verify its SHA-256 digest against
   `SHA256SUMS.txt`.
3. Extract the zip directly into `<your-vault>/.obsidian/plugins/` so the folder layout is:

   ```text
   <your-vault>/.obsidian/plugins/certapi/
     manifest.json
     main.js
     styles.css
     README.md
   ```

4. Reload Obsidian, open **Settings -> Community plugins**, and enable **Certapi**.
5. Open **Settings -> Certapi** and click **Test binary**. The plugin auto-detects `certapi.exe` on
   `PATH`, Scoop shims (`%USERPROFILE%\scoop\shims\certapi.exe`), and `%LOCALAPPDATA%\certapi\`,
   or you can enter an explicit binary path.

---

## Vault-sync security defaults

Obsidian vaults routinely sync to Obsidian Sync, Git, OneDrive, iCloud, or Dropbox. The plugin
enforces defensive defaults out of the box:

- **Global `--safe-mode` ON by default:** Every ```` ```certapi ```` block only runs read-only
  verbs (`GET`, `HEAD`, `OPTIONS`, and read-only GraphQL queries) unless the block explicitly sets
  `allow_mutation: true` (and you confirm the Cancel-focused confirmation modal).
- **Manual Run click by default:** Opening a note never fires network traffic automatically.
  Opt-in auto-run is only available for 100% offline `certapi-inspect` (`auto_run: true`) and
  read-only `certapi-health` (`auto_refresh: true`) when explicitly enabled in **Settings -> Certapi**.
- **Redacted Markdown writeback:** Every snapshot, triage diagnosis, and runbook verification
  callout written back to a note strips `Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`,
  Bearer JWTs, PEM private keys, and credential query parameters automatically (plus optional PII
  redaction via **Redact PII in Markdown writebacks**).
- **Stdin and environment secret piping:** Request bodies, offline auth tokens, and ephemeral
  256-bit MCP bearer tokens (`CERTAPI_MCP_TOKEN`) are passed over `stdin` or scoped child
  environment variables, never plaintext command-line arguments.
- **Vault Sync Guard:** When binding a vault folder as a `certapi workspace`, the Explorer checks
  `.gitignore` and `.obsidianignore` and flags any unignored `.env.local`, `.pfx`, `.p12`, `.key`,
  or PEM private-key file.

---

## Live executable Markdown code blocks

### 1. Request block (`certapi`)

Supports **both** clean `key: value` YAML headers (plus optional body) and raw `.http` syntax
automatically.

YAML header syntax:

````markdown
```certapi
name: Health check
method: GET
url: /v1/health
cert: CN=My Client Cert
http: 2
expect_status: 200
expect_max_ms: 1500
expect_json: $.status == ok
capture: api_version=$.version
```
````

Raw `.http` syntax:

````markdown
```certapi
# @name List orders
# @cert CN=My Client Cert
# @expect_status 200
GET https://api.internal.corp/v1/orders HTTP/2
Accept: application/json
```
````

After running, the card displays status, timing, byte size, TLS protocol, mTLS presentation status,
syntax-highlighted JSON/XML/text body, redacted headers, assertion results, **Copy cURL**
(redacted), **Insert Snapshot**, **Record `.certsnap`**, and **Generate SDK**.

### 2. Connection doctor block (`certapi-doctor`)

Runs `certapi doctor <url> --json` and renders an **interactive native-SVG Cyclorama Dawn
concentric seal**. Click any concentric ring (`URL`, `Proxy`, `DNS`, `TCP`, `TLS`, `Accepted CAs`,
`HTTP`) to inspect that stage's details, save a self-contained offline HTML5 report into your vault
(`--html-report`), insert a diagnosis callout, or jump straight to **Live Triage**.

````markdown
```certapi-doctor
url: https://api.internal.corp/v1/health
cert: CN=My Client Cert
```
````

### 3. Fleet certificate expiry radar (`certapi-health`)

Embeds a sortable expiry dashboard in Daily Notes or Operations MOCs via `certapi certs --health --json`,
combining your local Windows Certificate Store with remote `https://` targets.

````markdown
```certapi-health
store: CurrentUser
warn_days: 30
fail_days: 7
targets:
  - https://api.internal.corp
  - https://auth.internal.corp
```
````

### 4. Security posture audit (`certapi-audit`)

Runs `certapi audit <url> --json` inline, summarizes Critical/High/Medium/Low/Info findings,
inserts a redacted findings callout, or saves SARIF 2.1.0 (`--sarif`) and offline HTML reports into
your vault.

````markdown
```certapi-audit
url: https://api.internal.corp/v1/health
origin: https://portal.internal.corp
```
````

### 5. Contract drift radar (`certapi-diff`)

Runs `certapi diff-env --json` inside release checklists or RFCs to compare staging vs production
schemas, status codes, headers, TLS protocols, and p50/p99 latency.

````markdown
```certapi-diff
left_url: https://staging.internal.corp
right_url: https://prod.internal.corp
paths:
  - GET /v1/health
  - GET /v1/version
samples: 3
```
````

### 6. Offline auth and PKI decoder (`certapi-inspect`)

Pipes pasted JWTs, SAML 2.0 assertions, X.509 PEM certificates, CRL/OCSP/ASN.1 structures,
SPNEGO/NTLM tokens, or OIDC discovery JSON into `certapi inspect - --json` over `stdin` with zero
network calls.

````markdown
```certapi-inspect
type: auto

eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTEyMyJ9.sig
```
````

### 7. Cassette replay and diff (`certapi-cassette`)

Inspects, replays, and golden-master diffs `.certsnap` archives stored as vault attachments inside
incident post-mortems (`[[certapi-reports/session.certsnap]]`).

````markdown
```certapi-cassette
file: [[certapi-reports/incident-baseline.certsnap]]
compare: [[certapi-reports/after-fix.certsnap]]
```
````

---

## Frontmatter context and whole-note Runbook Runner

Add YAML frontmatter at the top of any runbook or project MOC so every `certapi*` block on the page
inherits shared defaults automatically:

```yaml
---
certapi_base_url: https://api.internal.corp
certapi_cert: CN=My Client Cert
certapi_store: CurrentUser
certapi_workspace: api
certapi_safe_mode: true
certapi_vars:
  tenant_id: corp-east
---
```

Variable resolution precedence is: block `var:` > bound workspace `.env` / `.env.local` >
note-scoped volatile session captures (`capture: key=$.path`) > note `certapi_vars`. Workspace
`.env` files win over response captures so untrusted server responses cannot hijack workspace
endpoints or credentials, and captures stay isolated per note in memory until cleared on vault close
or via **Certapi: Clear Volatile Session Captures**.

Run **Certapi: Run All Certapi Blocks in Active Note (Runbook Runner)** from the Command Palette to
execute every block top-to-bottom, propagate captures across steps, check assertions, and stamp a
redacted verification callout (`> [!success]` / `> [!failure]`) at the bottom of the note.

---

## Explorer sidebar, Live Triage, and Studio bridge

- **Certapi Explorer** (ribbon shield icon or **Certapi: Open Certapi Explorer**) provides four
  tabs:
  1. **Certs:** Browse live `CurrentUser` / `LocalMachine` certificates and CNG/PKCS#11 hardware
     providers, copy thumbprints, set `certapi_cert` in note frontmatter, or inspect X.509 details.
  2. **Workspace:** Bind a vault folder as a [Git folder workspace](32-Git-Workspaces-and-Cassettes.md),
     verify **Vault Sync Guard**, insert `.http` files as live blocks, initialize a workspace, or
     export saved collections to linked vault notes (`certapi export markdown`).
  3. **History:** Review ephemeral runs from the current Obsidian session and promote any run back
     into a Markdown block.
  4. **Studio:** Start and stop the full 10-panel [CertAPI Studio](29-Certapi-Studio.md) bound to
     your vault workspace folder (`certapi ui --port 0 --no-browser`).
- **Live mTLS Failure Triage Tree** (**Certapi: Open Live mTLS Failure Triage Tree**) runs
  `certapi doctor --json`, automatically jumps to the exact failing stage (`URL`, `Proxy`, `DNS`,
  `TCP`, `TLS`, `HTTP`), offers one-click follow-up probes (`proxy`, `tls`, `cors`, `certs`), and
  inserts a redacted diagnosis callout into the active note.

---

## Right-click editor actions and offline handbook sync

- **Right-click a pasted `curl` command** -> **Certapi: Convert cURL to Executable Block** converts
  flags/headers/body into a clean ```` ```certapi ```` block while scrubbing secret headers into
  `{{placeholder}}` variables.
- **Right-click a JWT, SAML blob, PEM cert, or SPNEGO token** -> **Certapi: Inspect Token / Cert
  Offline** opens the zero-network decoder modal with optional redacted writeback.
- **Right-click any `https://` URL** -> **Certapi: Run Doctor Probe on URL** opens the Quick Doctor
  seal modal.
- **Sync Offline Handbook into Vault** runs `certapi wiki export <vault>/certapi-handbook --obsidian`
  to export every embedded chapter with YAML frontmatter, Obsidian `[[wikilinks]]`, and
  `00-MOC-Certapi-Handbook.md`. You can also invoke it directly from a shell:

  ```powershell
  certapi wiki export .\certapi-handbook --obsidian --overwrite
  ```

---

## Vault-scoped MCP Control Center and URI links

Click the `[certapi]` status bar readout (or run **Certapi: Open Vault-Scoped MCP Control Center**)
to manage a loopback-only Streamable HTTP [MCP server](20-MCP-Server.md) (`--preset safe --http`):

- Generates an ephemeral 256-bit bearer token passed exclusively through `CERTAPI_MCP_TOKEN`.
- Copies secret-safe host configs via `--print-config` for Claude, Cursor, Codex, Antigravity,
  VS Code, Zed, and Windsurf.
- Verifies SHA-256 hash-chained audit logs (`--verify-audit`) and runs `--self-check` inline.

Optional read-only protocol deep links (`obsidian://certapi?action=doctor&url=https://api.internal.corp`)
validate the URL scheme, refuse embedded credentials or mutating actions, and always ask
confirmation before running a probe.

---

## Appearance

Cards default to **Cyclorama Dawn** (`LX 263` dark `#050507` and `LX 512` light `#F5F7F9`),
matching Obsidian's active Dark or Light mode automatically. Enable **Blend cards with active
Obsidian theme surfaces** in **Settings -> Certapi** to inherit your vault theme's canvas colors
while preserving Cyclorama Dawn steel/orange accents and terminal status tokens.
