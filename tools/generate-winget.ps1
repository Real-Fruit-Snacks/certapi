<#
.SYNOPSIS
    Generates standard WinGet v1.9 multi-file portable manifests for Real-Fruit-Snacks.certapi.

.DESCRIPTION
    Targets certapi-<Version>-win-x64-r2r.zip (InstallerType: zip, NestedInstallerType: portable)
    with ArchiveBinariesDependOnPath: true so WinGet adds the extracted package directory to PATH,
    preserving msquic.dll (HTTP/3) resolution beside certapi.exe and exposing all certapi-*.cmd
    multi-call shims.

.PARAMETER Version
    Release version (e.g. 3.0.0). Defaults to <Version> in ApiTester.Cli.csproj.

.PARAMETER ZipPath
    Path to certapi-<Version>-win-x64-r2r.zip used to compute the SHA-256 digest.

.PARAMETER Sha256
    Explicit 64-hex SHA-256 digest (used when ZipPath is not provided).

.PARAMETER OutputDir
    Target directory for the 3 YAML manifests. Defaults to
    artifacts/winget/manifests/r/Real-Fruit-Snacks/certapi/<Version>.
#>
[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$ZipPath = "",
    [string]$Sha256 = "",
    [string]$OutputDir = ""
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version 1

$repoRoot = Split-Path -Parent $PSScriptRoot
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

if ([string]::IsNullOrWhiteSpace($Version)) {
    $cliProj = [System.IO.File]::ReadAllText((Join-Path $repoRoot "src\ApiTester.Cli\ApiTester.Cli.csproj"))
    $m = [regex]::Match($cliProj, "<Version>([^<]+)</Version>")
    if (-not $m.Success) { throw "Could not determine <Version> from ApiTester.Cli.csproj." }
    $Version = $m.Groups[1].Value.Trim()
}
$Version = $Version.Trim().TrimStart("v", "V")

if (-not [string]::IsNullOrWhiteSpace($ZipPath)) {
    if (-not (Test-Path -LiteralPath $ZipPath)) {
        throw "Release zip not found: $ZipPath"
    }
    $Sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $ZipPath).Hash.ToUpperInvariant()
}

if ([string]::IsNullOrWhiteSpace($Sha256) -or $Sha256 -notmatch '^[0-9A-Fa-f]{64}$') {
    throw "A valid 64-character SHA-256 digest is required via -ZipPath or -Sha256."
}
$Sha256 = $Sha256.ToUpperInvariant()

if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $repoRoot "artifacts\winget\manifests\r\Real-Fruit-Snacks\certapi\$Version"
}
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

$packageId = "Real-Fruit-Snacks.certapi"
$tag = "v$Version"
$installerUrl = "https://github.com/Real-Fruit-Snacks/certapi/releases/download/$tag/certapi-$Version-win-x64-r2r.zip"
$releaseDate = [DateTimeOffset]::UtcNow.ToString("yyyy-MM-dd")

$versionYaml = @"
# yaml-language-server: `$schema=https://aka.ms/winget-manifest.version.1.9.0.schema.json

PackageIdentifier: $packageId
PackageVersion: $Version
DefaultLocale: en-US
ManifestType: version
ManifestVersion: 1.9.0
"@

$installerYaml = @"
# yaml-language-server: `$schema=https://aka.ms/winget-manifest.installer.1.9.0.schema.json

PackageIdentifier: $packageId
PackageVersion: $Version
InstallerLocale: en-US
InstallerType: zip
NestedInstallerType: portable
NestedInstallerFiles:
- RelativeFilePath: certapi.exe
  PortableCommandAlias: certapi
ArchiveBinariesDependOnPath: true
UpgradeBehavior: install
Commands:
- certapi
ReleaseDate: $releaseDate
Installers:
- Architecture: x64
  InstallerUrl: $installerUrl
  InstallerSha256: $Sha256
ManifestType: installer
ManifestVersion: 1.9.0
"@

$localeYaml = @"
# yaml-language-server: `$schema=https://aka.ms/winget-manifest.defaultLocale.1.9.0.schema.json

PackageIdentifier: $packageId
PackageVersion: $Version
PackageLocale: en-US
Publisher: Real-Fruit-Snacks
PublisherUrl: https://github.com/Real-Fruit-Snacks
PublisherSupportUrl: https://github.com/Real-Fruit-Snacks/certapi/issues
Author: Real-Fruit-Snacks
PackageName: certapi
PackageUrl: https://real-fruit-snacks.github.io/certapi/
License: MIT
LicenseUrl: https://github.com/Real-Fruit-Snacks/certapi/blob/main/LICENSE
ShortDescription: Windows certificate-store mTLS API client, diagnostic CLI, and local workbench
Description: Send mTLS HTTP, gRPC, GraphQL, WebSocket, SSE, MQTT, and SignalR requests directly with client certificates in the Windows certificate store without exporting private keys.
Moniker: certapi
Tags:
- api
- certificate
- cli
- curl
- grpc
- graphql
- http
- mtls
- pki
- tls
ReleaseNotesUrl: https://github.com/Real-Fruit-Snacks/certapi/releases/tag/$tag
Documentations:
- DocumentLabel: Documentation
  DocumentUrl: https://github.com/Real-Fruit-Snacks/certapi/blob/main/docs/USAGE.md
ManifestType: defaultLocale
ManifestVersion: 1.9.0
"@

function Write-UnixFile {
    param([string]$Path, [string]$Text)
    $normalized = ($Text -replace "`r`n", "`n").TrimEnd("`n") + "`n"
    [System.IO.File]::WriteAllText($Path, $normalized, $utf8NoBom)
}

Write-UnixFile (Join-Path $OutputDir "$packageId.yaml") $versionYaml
Write-UnixFile (Join-Path $OutputDir "$packageId.installer.yaml") $installerYaml
Write-UnixFile (Join-Path $OutputDir "$packageId.locale.en-US.yaml") $localeYaml

Write-Host "[ok] WinGet 1.9 manifests written to $OutputDir"
