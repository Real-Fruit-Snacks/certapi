# Contributing

Issues and pull requests are welcome. This is a one-maintainer project, so small, focused changes land fastest.

## Before a pull request

- Build and test on Windows with the .NET 10 SDK; `certapi` and the test project target `net10.0-windows`.
  `dotnet build -warnaserror` then `dotnet test --filter "Category!=StoreRoundTrip"`.
- `certapi.exe` is released as a Native AOT build, which also needs the Visual Studio C++ build tools:
  `dotnet publish src/ApiTester.Cli -c Release -r win-x64 -p:CertapiAot=true`. CI publishes it with
  warnings as errors, so run it after a change that uses reflection, serialization or native calls.
  Then run `python scripts/check-exe.py <folder>/certapi.exe`: it runs every command of the exe against
  servers on your machine. A new command needs a check there, or it fails.
- `certapi.exe` has to stay under 20 MiB; CI fails above that and warns when less
  than 64 KiB is left. `Unused.xml` and `NoEventPipe.xml` in
  `src/ApiTester.Cli` name what is left out of .NET, and why. `src/NoRecordPrinting.targets` leaves
  out the text and the hash code of record classes: a record class that is to be a key needs a
  `GetHashCode()` of its own.
- `StoreRoundTrip` tests touch the real certificate store and `TlsBinding` tests touch `netsh` bindings; both are opt-in and must stay that way.
- The `serve --vhost` tests skip themselves in a prompt that cannot bind `http://+:<port>/`; run elevated to include them (CI always does). Mark a new test that binds every interface `[WildcardBindingFact]`.
- Before a release, or after a change to anything Windows-specific (console, certificate stores,
  proxy detection, Windows sign-in, the updater), run `tools\windows-checks.ps1`. It builds and
  runs the suite, publishes `certapi.exe` as the release does, and checks it with only
  `msquic.dll` beside it against local test servers; `-Admin`, `-Network` and `-State` add the
  checks that need an elevated terminal, the internet, or the live workspace. It prints PASS / FAIL
  and writes a `results.txt`, and lists what still needs a person, such as typing at a console.
- Every behaviour lives in `ApiTester.Core` with a test. The commands in `ApiTester.Cli` are thin layers over it.
- Anything that writes an archive, export or log must route credentials through the existing redaction (`SecretHeaders` for headers). A test fails if new code builds a HAR request without passing its URL through `RecordedUrl`; other writers are covered only by their own tests, so add one for a new writer.
- Add a `CHANGELOG.md` entry under `[Unreleased]` in the house style: what changed, what broke, nothing else.
- Keep the versions of `ApiTester.Core` and `ApiTester.Cli` in sync. Use `vX.Y.Z` for release tags.

## Release

1. Update the project versions and the [changelog](CHANGELOG.md) in the candidate commit, and get it onto `main`.
2. Run **CI**, **Links** and **Stage release** (`release.yml`) from `main` while that is its newest commit. **Stage release** checks the .NET runtime version, runs the tests, builds the release files with `scripts/package-release.ps1` and attests their checksums. It has read-only access to repository contents, and it refuses any other branch, because `certapi update` installs only files that were attested from `main`.
3. Download the `certapi-release` artifact. Verify `SHA256SUMS.txt` and test `certapi.exe` and the handbook before publishing.
4. As the repository owner, tag that same commit and attach the verified files to a GitHub release. Include the changelog entry and links to `certapi.exe` and the zip. Check the live downloads and the published checksums.
5. If a published file did not come from that run, run **Attest Published Release** (`attest-release.yml`) from `main` with the tag and the SHA-256 of your own `SHA256SUMS.txt` (`Get-FileHash SHA256SUMS.txt`), right after publishing. It signs nothing when the release holds another list. Until then every installed copy refuses the update and says the file may have been replaced.
6. Update a copy of the previous version with `certapi update`. `certapi update --check` only looks for a newer version and does not check its files.

## Style

Use sentence case and label actions with the verbs people see in `--help`.
Follow the [design and asset guide](docs/DESIGN.md) for Pages and offline exports.
Run `python scripts/verify-brand.py --repo .` before publishing interface changes.
