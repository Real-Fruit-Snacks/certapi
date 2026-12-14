# Contributing

Issues and pull requests are welcome. This is a one-maintainer project, so small, focused changes land fastest.

## Before a pull request

- Build and test on Windows; the app is WPF and the test project targets `net10.0-windows`.
  `dotnet build -warnaserror` then `dotnet test --filter "Category!=StoreRoundTrip"`.
- `StoreRoundTrip` tests touch the real certificate store and `TlsBinding` tests touch `netsh` bindings; both are opt-in and must stay that way.
- The `serve --vhost` tests skip themselves in a prompt that cannot bind `http://+:<port>/`; run elevated to include them (CI always does). Mark a new test that binds every interface `[WildcardBindingFact]`.
- Before a release, or after a change to anything Windows-specific (console, certificate stores,
  proxy detection, Windows sign-in, the updater), run `tools\windows-checks.ps1`. It builds and
  runs the suite, publishes the exes as `release.yml` does, and checks the lone `certapi.exe`
  against local test servers; `-Admin`, `-Network` and `-State` add the checks that need an
  elevated terminal, the internet, or the live workspace. It prints PASS / FAIL and writes a
  `results.txt`, and lists what still needs a person: the desktop app, and typing at a console.
- Every behaviour lives in `ApiTester.Core` with a test. The app and `certapi` are thin layers over it.
- Anything that writes an archive, export or log must route credentials through the existing redaction (`SecretHeaders` for headers). A test fails if new code builds a HAR request without passing its URL through `RecordedUrl`; other writers are covered only by their own tests, so add one for a new writer.
- Add a `CHANGELOG.md` entry under `[Unreleased]` in the house style: what changed, what broke, nothing else.
- Keep the four project versions in sync. Use `vX.Y.Z` for release tags.

## Release

1. Update the project versions and the [changelog](CHANGELOG.md) on the candidate commit.
2. Run **CI**, **Links** and **Stage release** on that commit. The last workflow checks the offline kit and .NET runtime, tests the client, packages the builds and attests their checksums. It has read-only access to repository contents.
3. Download the `certapi-release` artifact. Verify `SHA256SUMS.txt` and test the desktop app, CLI and handbook before publishing.
4. As the repository owner, tag that same commit and attach the verified files to a GitHub release. Include the changelog entry and links to both Windows executables. Check the live downloads and the published checksums.

## Developing offline

Each release has `certapi-<version>-dev-windows-x64.zip`, a dev kit for a Windows x64 machine with no network. It unzips to one folder, `certapi-<version>-dev\`: the repository at the tag (no `.git`) and `offline\`, with every NuGet package that the solution, the self-contained publish of the app and `certapi`, and the local tool (Stryker.NET) restore, the .NET runtime packs among them; the wheels `docs/art/requirements.txt` names; the licence of each; and `setup.ps1`.

1. From a machine that can download, install what the kit does not carry: the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) and, for the seal only, [Python 3.13](https://www.python.org/downloads/windows/). The kit's `offline\README.md` names the exact versions CI used and links their offline installers. The SDK has to bundle the same .NET runtime as the kit's runtime packs, so take the one it names. Windows PowerShell 5.1 runs the setup; git and Visual Studio are not needed.
2. In the kit: `powershell -ExecutionPolicy Bypass -File offline\setup.ps1`. It says what is missing, writes a `nuget.config` with the kit as the only package source, restores everything from it, and makes `.venv` for `docs/art` with a `pip.ini` that keeps pip offline. It needs no network.
3. Build, test and publish as CI does; `setup.ps1` prints the commands.

`tools/build-dev-kit.ps1` builds the kit (it needs the network); `tools/dev-kit/` has the setup script and the README the build fills in. Versions come from where CI reads them: the projects, `.config/dotnet-tools.json`, `docs/art/requirements.txt` and `docs/art/.python-version`. CI's Dev kit job builds the kit on every push, unzips it into a fresh folder, cuts off the internet and the package registries, and runs the setup, the build, the tests, the publish and the seal check from the kit alone; the release workflow runs the same job on the selected commit. certapi reads the proxy variables as its own settings, so for the tests `NO_PROXY` also lists the reserved names some of them give servers on the machine, such as `site.test` and `api.example.com`; a new test that reaches one direct adds its name there. A new package needs no change to any of this, but one whose licence is not MIT, Apache-2.0 or BSD stops the build until someone has read its terms and listed it in the script.

## Style

Use sentence case and label actions with the verbs people see in the app.
Follow the [design and asset guide](docs/DESIGN.md) for the desktop app, Studio, Pages and offline exports.
Run `python scripts/verify-brand.py --repo .` before publishing interface changes.
