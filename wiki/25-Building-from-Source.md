# 25. Building from Source

Prefer to compile it yourself, or want to contribute? Here's the layout and the commands.

## Prerequisites

- **.NET 10 SDK** (software development kit), 10.0.404 or later (Windows). `global.json` asks for
  it, so a machine that has only an older or newer major version says so instead of building. The
  exes are self-contained and carry the runtime of the SDK that built them, so build releases
  with the newest 10.0 SDK: that is what gives them the runtime's latest security fixes.
- Windows 10 / 11 (the app is WPF — Windows Presentation Foundation; the tests use the Windows
  certificate APIs — application programming interfaces).

## Solution layout

```
ApiTester.sln
├─ src/
│  ├─ ApiTester.Core/   # the engine: HTTP/mTLS, model, state, parsing, streaming, OAuth, mock…
│  ├─ ApiTester.Cli/    # certapi — the command-line client (Commands/*)
│  ├─ ApiTester.Grpc/   # gRPC calls: reflection, descriptor sets, Protobuf JSON
│  └─ ApiTester.App/    # the WPF desktop app
├─ tests/
│  └─ ApiTester.Tests/  # xUnit tests (Core + CLI + a few WPF load smokes)
├─ docs/                # the GitHub Pages site
├─ wiki/                # this handbook
└─ wordlists/           # the starter endpoint list
```

The **Core** library holds all the logic; the **CLI** (command-line interface) and **App** are thin
front ends over it. Most
behavior is testable without the GUI (graphical user interface).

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

## Run the two front ends

```powershell
dotnet run --project src/ApiTester.App     # the desktop app
dotnet run --project src/ApiTester.Cli -- send https://api.github.com/zen
```

(Everything after `--` is passed to `certapi`.)

## Publish self-contained executables

```powershell
dotnet publish src/ApiTester.App -c Release -r win-x64 --self-contained -o publish
dotnet publish src/ApiTester.Cli -c Release -r win-x64 --self-contained -o publish-cli
# -> publish/ApiTester.App.exe   and   publish-cli/certapi.exe
```

These bundle the .NET runtime, so they run on any Windows 10/11 x64 machine with nothing installed.

## Build offline

Each release has `certapi-<version>-dev-windows-x64.zip`: the source at the tag and every package
a build fetches, with a setup script that needs no network. Install the .NET SDK (and, for the
seal, Python) that its `offline\README.md` names, run
`powershell -ExecutionPolicy Bypass -File offline\setup.ps1` in the unzipped folder, then the
commands above. [Developing offline](../CONTRIBUTING.md#developing-offline) has the details.

## Releases

The maintainer runs the Windows and Linux checks, link checks and **Stage release** workflow
on one commit. All four projects share the same version. The workflow also builds and tests
the developer kit offline and checks the packaged .NET runtime.

The workflow saves the verified files for review. The maintainer publishes the release from
that commit after checking the executables, handbook and checksums. Each release includes
a source archive (`.tar.gz`) and the offline developer kit (`.zip`).

## Contributing

- Keep logic in **Core** with tests; the front ends stay thin.
- The tests avoid the network and real certificates — follow the existing loopback-server pattern.
- Run `dotnet test` before opening a pull request.

---

Back to the [handbook home](README.md).
