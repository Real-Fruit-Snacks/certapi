# 25. Building from Source

Prefer to compile it yourself, or want to contribute? Here's the layout and the commands.

## Prerequisites

- **.NET 10 SDK** (software development kit), 10.0.404 or later. `global.json` asks for
  it, so a machine that has only an older or newer major version says so instead of building. The
  published exe carries the runtime of the SDK that built it, so build releases
  with the newest 10.0 SDK: that is what gives it the runtime's latest security fixes.
- **Windows 10 or 11.** The tests use the Windows certificate APIs (application programming
  interfaces).
- **The Visual Studio C++ build tools**, only to publish `certapi.exe` the way a release does.
- **Python 3**, only for the release script, which builds the single-file handbook with it.

## Solution layout

```
ApiTester.sln
├─ src/
│  ├─ ApiTester.Core/   # the engine: HTTP/mTLS, model, state, parsing, streaming, OAuth, mock…
│  └─ ApiTester.Cli/    # certapi — the commands (Commands/*) and their help (Help/*)
├─ tests/
│  └─ ApiTester.Tests/  # xUnit tests
├─ docs/                # the GitHub Pages site
├─ scripts/             # the release script and the brand check
├─ tools/               # handbook generator, package manifests, Windows checks
├─ wiki/                # this handbook
└─ wordlists/           # the starter endpoint list
```

The **Core** library holds all the logic; the commands in **Cli** are thin layers over it.

## Build and test

```powershell
dotnet build   -c Release
dotnet test    -c Release --filter "Category!=StoreRoundTrip"
```

The `StoreRoundTrip` tests write a certificate into your Windows certificate store and remove it
again; the filter leaves them out, as CI does. Drop the filter to run them too.

The test suite is fast and self-contained — it spins up loopback mTLS (mutual Transport Layer
Security)/HTTP (Hypertext Transfer Protocol) servers in memory (no
network, no real certificates needed).

The virtual-host tests (`serve --vhost`) bind every interface, which Windows allows only from an
elevated prompt or with a URL reservation. In an ordinary prompt they are reported as **skipped**,
with that reason; run `dotnet test` elevated to include them. CI always runs them.

## Run it from source

```powershell
dotnet run --project src/ApiTester.Cli -- send https://api.github.com/zen
dotnet run --project src/ApiTester.Cli -- tui https://api.github.com/zen
```

(Everything after `--` is passed to `certapi`.)

## Publish certapi.exe

```powershell
dotnet publish src/ApiTester.Cli -c Release -r win-x64 -p:CertapiAot=true -o publish
# -> publish/certapi.exe and publish/msquic.dll
```

This is a native build (.NET Native AOT, ahead-of-time compilation), the same one a release has. It
runs on any 64-bit Windows 10 or 11 machine with no .NET runtime installed. Keep `msquic.dll` beside
the exe if you use HTTP/3.

A native build can't use everything .NET offers, such as some reflection. The checks publish it with
`-warnaserror`, so do the same after a change that uses reflection, serialization or native calls.
Then run every command of the exe against servers on your own machine, which takes a few seconds:

```powershell
python scripts/check-exe.py publish\certapi.exe
```

## Build the release files

```powershell
.\scripts\package-release.ps1
```

This publishes `certapi.exe` as above and writes every download to `dist\release`: the exe and
`msquic.dll`, the zip of both with the `certapi-<command>.cmd` shortcuts, the wordlist, the handbook as
a zip and as one HTML (Hypertext Markup Language) file, the Scoop and WinGet manifests, an SBOM
(software bill of materials) and `SHA256SUMS.txt`. `-OutputDir` writes them somewhere else and
`-Version` sets the version number.

## Linux and macOS

There is no download for these, but the command line builds for them, without `certapi browse`:

```powershell
dotnet build src/ApiTester.Cli/ApiTester.Cli.csproj -c Release -p:CertapiPortable=true
```

The checks build and test this version on Linux.

## Releases

The maintainer runs the **CI** (continuous integration), **Links** and **Stage release**
(`release.yml`) workflows from `main`, on one commit. Both projects under `src` share the same version, and **Stage release** stops if they
don't, if that version is already released from another commit, or if the .NET runtime inside
`certapi.exe` isn't the newest 10.0 patch. It then runs the tests,
builds the files with `scripts/package-release.ps1`, adds a source archive (`.tar.gz`), and signs a
statement of where the files were built.

The workflow saves the verified files for review. The maintainer publishes the release from
that commit after checking the executable, handbook and checksums.

[`certapi update`](21-CLI-Reference.md#update) installs only files whose statement was signed from
`main`, so **Stage release** refuses to run from another branch. Files that were built any other way need
**Attest Published Release** (`attest-release.yml`), run from `main` with the release's tag and the
SHA-256 of your own `SHA256SUMS.txt` right after publishing; it signs nothing when the release holds
another list. The last step is a real update from the version before: `certapi update --check` doesn't
check the files.

## Contributing

- Keep logic in **Core** with tests; the commands stay thin.
- The tests avoid the network and real certificates — follow the existing loopback-server pattern.
- Run `dotnet test` before opening a pull request.

---

Back to the [handbook home](README.md).
