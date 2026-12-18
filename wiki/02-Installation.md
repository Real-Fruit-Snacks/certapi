# 2. Installation

## Requirements

- **Windows 10 or 11**, 64-bit.
- Nothing else for the self-contained downloads — the .NET 10 runtime is bundled.
- The **Rendered website** view uses the Microsoft Edge **WebView2** runtime, which ships with
  Windows 11 and up-to-date Windows 10. If it's missing, only that one tab is affected; everything
  else works.

## Download (recommended)

Grab the latest release from the repository's **Releases** page. Each release attaches:

| Asset | What it is | Primary use case |
|---|---|---|
| `ApiTester.App.exe` | Standalone WPF desktop app (self-contained, x64) | Interactive Windows desktop client with zero extraction or install |
| `certapi.exe` | Standalone ReadyToRun CLI (self-contained, x64, all 47 commands) | Drop-in scripting/CI binary when you need every command including `browse` |
| `certapi-<version>-win-x64-aot.zip` | Native AOT CLI (~22.9 MiB exe, 46 commands, no `browse`) + `msquic.dll` + 21 `.cmd` shims | Smallest footprint, fastest startup, and `certapi-studio.cmd` on locked-down machines |
| `certapi-<version>-win-x64-r2r.zip` | ReadyToRun CLI (all 47 commands) + `msquic.dll` + 21 `.cmd` shims | Full CLI + HTTP/3 + shortcut shims in one `PATH`-ready archive (also WinGet target) |
| `certapi-<version>-win-x64-app.zip` | Zipped publish folder for `ApiTester.App.exe` | Internal software catalogs or proxies that prefer `.zip` archives over raw `.exe` files |
| `msquic.dll` | Microsoft QUIC native library | Pair beside standalone `certapi.exe` or `ApiTester.App.exe` to enable `--http3` |
| `common-api-endpoints.txt` | Starter wordlist for [endpoint discovery](14-Endpoint-Discovery.md) | Customize or version-control your own endpoint list for `certapi fuzz -w` |
| `certapi.json` | [Scoop](https://scoop.sh) package manifest | Managed install and upgrades (`scoop install` / `scoop update certapi`) |
| `certapi-<version>.cdx.json` | CycloneDX 1.5 SBOM of shipping NuGet dependencies | Security, InfoSec, and compliance dependency/license scanning |
| `SHA256SUMS.txt` | SHA-256 digest list for all release files (SLSA-attested) | Manual integrity checks, `certapi update` verification, and provenance checks |
| `certapi-<version>-handbook.html` | Single-file air-gapped HTML5 handbook with instant `Ctrl+K` search, CLI Command Builder, and mTLS Triage Tree (starting in `v3.1.0`) | Double-click offline docs in any browser on air-gapped or restricted machines with zero network calls |
| `certapi-<version>-wiki.zip` | Offline Markdown bundle of this entire handbook (`wiki/*.md`, starting in `v3.1.0`) | Searching, grepping, or syncing the raw Markdown chapters in local editors or Obsidian vaults |
| `certapi-<version>-obsidian-plugin.zip` | Desktop-only Cyclorama Dawn Obsidian plugin (`certapi/{manifest.json,main.js,styles.css,README.md}`, starting in `v3.3.0`) | Unzip into `<vault>/.obsidian/plugins/` for live mTLS Markdown runbooks, Doctor seals, offline auth decoding, and MCP control |
| `certapi-<version>-src.tar.gz` | Tagged repository source snapshot (`git archive`) | Auditing release source or building online on Windows, Linux, or macOS |
| `certapi-<version>-dev-windows-x64.zip` | Complete offline developer kit (source + NuGet + Python/seal bundle) | Building, testing, and publishing inside an air-gapped network with zero internet |

Both `.exe` files are **portable** — no installer, no admin rights. Put them anywhere (a USB
(Universal Serial Bus) stick, a locked-down VM (virtual machine)) and run them, with `msquic.dll`
beside them if you want `--http3`. To use `certapi` from any prompt, drop `certapi.exe` (and
`msquic.dll`) in a folder that's on your `PATH`.

On a machine with no network, copy them across the same way: they need nothing from the internet
and no .NET install.

## Release asset use cases

You do not need to download everything on the Releases page. Pick only the files that match how you
plan to run, deploy, or audit `certapi`:

### Desktop and CLI binaries

- **`ApiTester.App.exe`** — Pick this if you want the Windows WPF desktop GUI as a single
  double-click executable. It needs no installer, no admin rights, and no `.NET` install. Keep
  `certapi.exe` in the same folder if you want the in-app updater (or `certapi update`) to keep
  both front ends in sync.
- **`certapi.exe`** — Pick this if you want a single standalone CLI binary with all **47 commands**,
  including headless WebView2 `certapi browse` and embedded **CertAPI Studio** (`certapi ui`).
  Best for PowerShell scripts, CI runners, and Windows Server hosts where copying one file onto
  `PATH` is simplest.
- **`certapi-<version>-win-x64-aot.zip`** — Pick this when binary size and cold-start speed matter
  most (locked-down corporate laptops, jump boxes, USB drives, high-frequency shell calls, or tight
  CI caches). It contains the ~22.9 MiB Native AOT `certapi.exe` (46 commands — everything except
  WebView2 `browse`, including `batch`, `wiki`, and the 10-panel CertAPI Studio), `msquic.dll` for HTTP/3,
  `certapi-studio.cmd` (double-click to open CertAPI Studio in app mode), and 20 `certapi-*.cmd`
  multi-call shims (`certapi-doctor`, `certapi-bench`, `certapi-inspect`, `certapi-graphql`,
  `certapi-diff-env`, and more).
- **`certapi-<version>-win-x64-r2r.zip`** — Pick this when you want a single zip archive with the
  full **47-command** ReadyToRun `certapi.exe` (keeping `certapi browse`), `msquic.dll`,
  `certapi-studio.cmd`, and all 20 `certapi-*.cmd` shims ready to unpack onto `PATH`. This is also
  the portable bundle referenced by WinGet manifests generated via `tools/generate-winget.ps1`.
- **`certapi-<version>-win-x64-app.zip`** — Pick this when distributing the WPF desktop app through
  corporate proxies, internal artifact repositories, or IT packaging scripts that block raw `.exe`
  downloads or expect an extracted application folder.

### Companion runtime and wordlist files

- **`msquic.dll`** — Download this **only** if you grabbed standalone `ApiTester.App.exe` or
  `certapi.exe` and want HTTP/3 over QUIC (`--http3` in `send`, `doctor`, `tls`, or Studio). Place
  it in the exact same directory as the `.exe`. You do **not** need a separate download if you
  installed via Scoop or extracted `win-x64-aot.zip` or `win-x64-r2r.zip` (all three already
  include it). Every HTTP/1.1 and HTTP/2 feature works without it.
- **`common-api-endpoints.txt`** — Download this when you want to inspect, edit, or extend the
  starter endpoint list with internal API routes before running `certapi fuzz <url> -w common-api-endpoints.txt`
  (see [Endpoint Discovery](14-Endpoint-Discovery.md)). `certapi.exe` already embeds a default copy
  internally, so skip this file unless you want to customize it.

### Package managers, integrity, and compliance

- **`certapi.json`** — Use this with [Scoop](https://scoop.sh) if you want automated installation,
  `PATH` wiring, a Start Menu shortcut, and one-command upgrades:

  ```powershell
  scoop install https://github.com/Real-Fruit-Snacks/certapi/releases/latest/download/certapi.json
  scoop update certapi
  ```

  Scoop pulls `certapi.exe`, `ApiTester.App.exe`, and `msquic.dll` together and checks their hashes
  automatically.
- **`certapi-<version>.cdx.json`** — Hand this CycloneDX 1.5 SBOM (Software Bill of Materials) to
  InfoSec, compliance, or vulnerability-management tools (Dependency-Track, Grype, Snyk, or
  internal review boards). It lists only the shipping NuGet dependencies compiled into the release
  binaries, with exact versions and licenses.
- **`SHA256SUMS.txt`** — Download this alongside any binary or archive to verify file integrity
  before execution (or verify GitHub's SLSA build provenance attestation against it). `certapi update`
  and the desktop updater download and verify this file automatically before replacing binaries.

### Documentation, source, and offline builds

- **`certapi-<version>-handbook.html`** *(included in `v3.1.0`+)* — Pick this when
  you want the entire searchable handbook, interactive CLI Command Builder, and mTLS Failure Triage
  Tree in a **single self-contained HTML file** with hash-locked CSP and zero network calls. Open it
  directly via `file://` in Edge, Chrome, or Firefox on any air-gapped workstation or print chapters to
  PDF.
- **`certapi-<version>-wiki.zip`** *(included in `v3.1.0`+)* — Pick this when you
  want the raw Markdown source of every chapter (`wiki/*.md`, including the full CLI reference and
  troubleshooting chapters) for `rg`/grep searching or importing into a local documentation vault.
- **`certapi-<version>-obsidian-plugin.zip`** *(included in `v3.3.0`+)* — Pick this when you want
  to run Windows Certificate Store mTLS requests, live concentric Doctor seals, fleet certificate
  expiry radars, offline JWT/SAML/X.509/SPNEGO decoding, live triage trees, and vault-scoped MCP
  control directly inside Obsidian Desktop. Extract into `<your-vault>/.obsidian/plugins/` and
  enable **Certapi** under Community plugins (see [Obsidian Plugin](36-Obsidian-Plugin.md)).
- **`certapi-<version>-src.tar.gz`** — Pick this for source-code security review at the exact
  release tag, for compiling your own internally signed Windows binaries on an online build machine,
  or for building the portable `net10.0` headless CLI on Linux or macOS (`-p:CertapiPortable=true`;
  see [Building from Source](25-Building-from-Source.md)).
- **`certapi-<version>-dev-windows-x64.zip`** — Pick this for air-gapped or restricted corporate
  networks where build machines cannot reach `nuget.org` or the public internet. It bundles the
  tagged source tree together with every NuGet package and seal-generation tool required to run
  `offline\setup.ps1`, build with `-warnaserror`, run the test suite, and publish self-contained
  executables completely offline (see [Developing offline](../CONTRIBUTING.md#developing-offline)).

## First run

1. Double-click `ApiTester.App.exe`. The main window opens on your last workspace (empty the first
   time).
2. If you have client certificates in your Windows store, they appear in the **Client cert** dropdown
   on the request line. No certs? That's fine — you can still test any endpoint that doesn't require
   one.
3. Prove the whole certificate path works without a real server: click **Run Self-Test** at the
   bottom of the window (or run `certapi selftest`). See [Self-Test](23-Troubleshooting.md#self-test).

## Where your data lives

The app stores its workspace — tabs, collections, environments, history, saved tokens, and your theme
choice — in:

```
%AppData%\CertApiTester\state.json
```

That's a single JSON (JavaScript Object Notation) file. Back it up, or hand it to a teammate, and
everything travels with it — except secrets (captured tokens/cookies, saved auth values, variables
marked **secret**), which are encrypted with the Windows Data Protection API (DPAPI) for the Windows
user who saved them, so they don't travel to a different user or machine. The
CLI (command-line interface) reads the same file by default, so requests you build in the app are runnable headless
immediately. You can also point either tool at a separate **workspace file** with `--workspace` — see
[Collections & History](10-Collections-and-History.md).

## Updating

- **Command line:** `certapi update` replaces `certapi.exe` (and `ApiTester.App.exe` beside it) with the latest release; `certapi update --check` only asks. See [`update`](21-CLI-Reference.md#update).
- **Desktop app:** **Help › About › Check for updates**. When a newer release exists, an **Update to x.y.z** button appears in the title bar; it downloads the app (and `certapi.exe` when it sits in the same folder), checks each file, replaces them and restarts. Tick **Check for a new release when certapi starts** to have the app ask GitHub at most once a day — it is off until you turn it on, and the app makes no other call of its own.

Both check every file against the SHA-256 GitHub publishes for it before anything is replaced; nothing changes if a check fails. A copy installed with Scoop is updated with `scoop update certapi`. The app's check goes out through Windows' own proxy settings; on a network that needs a CA file or a PAC file of your own, use `certapi update` with `--ca-file` / `--pac`, which updates the app beside it too.

## Verifying a download

The self-contained `.exe` files are large (about 50 MB for `certapi.exe` and 170 MB for the app) because they bundle the runtime, already compiled for Windows x64 so they start fast — that's
expected. To verify a file by hand, compare `Get-FileHash certapi.exe` with its line in the release's
`SHA256SUMS.txt`. The executables are **not** code-signed unless your build pipeline signs them.

## Building it yourself

Prefer to compile from source? See [Building from Source](25-Building-from-Source.md).

Next: [Quick Start](03-Quick-Start.md).
