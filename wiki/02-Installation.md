# 2. Installation

## Requirements

- **Windows 10 or 11**, 64-bit.
- Nothing else. `certapi.exe` is a native program and needs no .NET runtime.
- `certapi browse`, which renders web pages, uses the Microsoft Edge **WebView2** runtime. It ships
  with Windows 11 and up-to-date Windows 10. If it's missing, only that one command is affected.
- HTTP/3 (`--http3`) needs `msquic.dll` beside `certapi.exe`, and Windows 11 or Windows Server 2022
  or later.

## Download (recommended)

Grab the latest release from the repository's **Releases** page. Each release attaches:

| Asset | What it is | Primary use case |
|---|---|---|
| `certapi.exe` | The whole program: one native exe (x64) with all 45 commands | One file to drop on `PATH`, a CI runner, or a USB stick |
| `msquic.dll` | Microsoft QUIC native library | Keep it beside `certapi.exe` to enable `--http3` |
| `certapi-<version>-win-x64.zip` | `certapi.exe` + `msquic.dll` + 18 `.cmd` shims | Everything in one `PATH`-ready archive (also the WinGet target) |
| `common-api-endpoints.txt` | Starter wordlist for [endpoint discovery](14-Endpoint-Discovery.md) | Customize or version-control your own endpoint list for `certapi fuzz -w` |
| `certapi.json` | [Scoop](https://scoop.sh) package manifest | Managed install and upgrades (`scoop install` / `scoop update certapi`) |
| `certapi-<version>-handbook.html` | This handbook as one HTML file, with `Ctrl+K` search, a CLI Command Builder, and an mTLS Triage Tree | Double-click offline docs in any browser, with zero network calls |
| `certapi-<version>-wiki.zip` | This handbook as Markdown (`wiki/*.md`) | Searching, grepping, or keeping the chapters with your own notes |
| `certapi-<version>-src.tar.gz` | Tagged repository source snapshot (`git archive`) | Auditing the release source, or building it yourself |
| `certapi-<version>.cdx.json` | CycloneDX 1.5 SBOM of shipping NuGet dependencies | Security, InfoSec, and compliance dependency/license scanning |
| `SHA256SUMS.txt` | SHA-256 digest list for all release files (SLSA-attested) | Manual integrity and provenance checks |

`certapi.exe` is **portable** — no installer, no admin rights. Put it anywhere (a USB (Universal
Serial Bus) stick, a locked-down VM (virtual machine)) and run it, with `msquic.dll` beside it if you
want `--http3`. To use `certapi` from any prompt, drop both files in a folder that's on your `PATH`.

On a machine with no network, copy them across the same way: they need nothing from the internet
and no .NET install.

## Release asset use cases

You do not need to download everything on the Releases page. Pick only the files that match how you
plan to run, deploy, or audit `certapi`:

### The program

- **`certapi.exe`** — Pick this if you want one file. It holds all **45 commands**, including
  `certapi browse` and the terminal interface (`certapi tui`). Best for PowerShell scripts, CI runners, and Windows Server hosts where copying one file onto
  `PATH` is simplest.
- **`certapi-<version>-win-x64.zip`** — Pick this if you want everything ready to unpack onto `PATH`:
  `certapi.exe`, `msquic.dll` for HTTP/3, and 18 `certapi-*.cmd` shims, each of which runs one
  command (`certapi-bench`, `certapi-inspect`, `certapi-graphql`, `certapi-diff-env`, and more). WinGet manifests generated with
  `tools/generate-winget.ps1` point at this zip.

### Companion files

- **`msquic.dll`** — Download this **only** if you took the standalone `certapi.exe` and want HTTP/3
  over QUIC (`--http3`). Place it in the same folder as the exe. The zip
  and the Scoop install already include it. Every HTTP/1.1 and HTTP/2 feature works without it.
- **`common-api-endpoints.txt`** — Download this when you want to inspect, edit, or extend the
  starter endpoint list with internal API routes before running `certapi fuzz <url> -w common-api-endpoints.txt`
  (see [Endpoint Discovery](14-Endpoint-Discovery.md)). `certapi.exe` already embeds a default copy
  internally, so skip this file unless you want to customize it.

### Package managers, integrity, and compliance

- **`certapi.json`** — Use this with [Scoop](https://scoop.sh) if you want automated installation,
  `PATH` wiring, and one-command upgrades:

  ```powershell
  scoop install https://github.com/Real-Fruit-Snacks/certapi/releases/latest/download/certapi.json
  scoop update certapi
  ```

  Scoop pulls `certapi.exe` and `msquic.dll` together and checks their hashes automatically.
- **`certapi-<version>.cdx.json`** — Hand this CycloneDX 1.5 SBOM (Software Bill of Materials) to
  InfoSec, compliance, or vulnerability-management tools (Dependency-Track, Grype, Snyk, or
  internal review boards). It lists what the release ships: the NuGet package and the .NET runtime
  compiled into the exe, and `msquic.dll`, with exact versions, licenses and SHA-256 hashes.
- **`SHA256SUMS.txt`** — Download this alongside any other file to verify its integrity before you
  use it (or verify GitHub's SLSA build provenance attestation against it).

### Documentation and source

- **`certapi-<version>-handbook.html`** — Pick this when you want the entire searchable handbook,
  interactive CLI Command Builder, and mTLS Failure Triage Tree in a **single self-contained HTML
  file** with hash-locked CSP and zero network calls. Open it directly via `file://` in Edge, Chrome,
  or Firefox on any air-gapped workstation, or print chapters to PDF.
- **`certapi-<version>-wiki.zip`** — Pick this when you want the raw Markdown source of every chapter
  (`wiki/*.md`, including the full CLI reference and troubleshooting chapters) for `rg`/grep
  searching. The same chapters are inside `certapi.exe`: `certapi wiki` searches and prints them, and
  `certapi wiki export` writes them to a folder.
- **`certapi-<version>-src.tar.gz`** — Pick this for source-code security review at the exact
  release tag, for compiling your own internally signed Windows binary, or for building the portable
  `net10.0` headless CLI on Linux or macOS (`-p:CertapiPortable=true`; see
  [Building from Source](25-Building-from-Source.md)).

## First run

1. Open a terminal in the folder that holds `certapi.exe` and check that it runs:

   ```powershell
   certapi --version
   ```

2. List the client certificates in your Windows store. No certs? That's fine — you can still test
   any endpoint that doesn't require one.

   ```powershell
   certapi certs
   ```

3. Prove the whole certificate path works without a real server. See
   [Self-Test](23-Troubleshooting.md#self-test).

   ```powershell
   certapi selftest
   ```

## Where your data lives

certapi stores its workspace — collections, chains, environments, and saved tokens — in:

```
%AppData%\CertApiTester\state.json
```

That's a single JSON (JavaScript Object Notation) file. Back the file up, or hand it to a teammate, and everything in it travels — except secrets (captured
tokens/cookies, saved auth values, variables marked **secret**), which are encrypted with the Windows
Data Protection API (DPAPI) for the Windows user who saved them, so they don't travel to a different
user or machine. Every command reads this file by default. Use `--workspace` to
work with a separate **workspace file** or folder instead — see
[Collections & Workspaces](10-Collections-and-History.md).

## Updating

`certapi update` replaces `certapi.exe`, and `msquic.dll` beside it, with the latest release.
`certapi update --check` only asks whether there is one. See [`update`](21-CLI-Reference.md#update).

Every file is checked against the SHA-256 GitHub publishes for it, and against its signed build
provenance, before anything is replaced; nothing changes if a check fails. On a network that needs a CA file or a PAC file of your own, add
`--ca-file` / `--pac`. certapi never checks for a release on its own.

A copy installed with Scoop is updated with `scoop update certapi`, and one installed with WinGet with
`winget upgrade Real-Fruit-Snacks.certapi`.

> **Updating from 3.x:** if `ApiTester.App.exe` sits beside your 3.x `certapi.exe`, `certapi update`
> refuses to install a release that has no desktop app. Run `certapi update --no-app` once. After
> that, plain `certapi update` works. Close and delete `ApiTester.App.exe`: if it is open while certapi
> saves a change to the workspace, it overwrites that change when it closes.
>
> The 3.3.2 program can print `Unhandled exception` after its line `certapi 3.3.2 -> …`, because its own
> file has just been replaced. The update is complete by then: `certapi --version` shows the new version.

## Verifying a download

To verify a file by hand, compare `Get-FileHash certapi.exe` with its line in the release's
`SHA256SUMS.txt`. The executable is **not** code-signed unless your build pipeline signs it.

## Building it yourself

Prefer to compile from source? See [Building from Source](25-Building-from-Source.md).

Next: [Quick Start](03-Quick-Start.md).
