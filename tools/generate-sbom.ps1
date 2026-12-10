<#
.SYNOPSIS
    Generates a CycloneDX 1.5 JSON SBOM covering all shipping NuGet packages in src/.

.DESCRIPTION
    Scans only shipping source projects (src/ApiTester.Core, src/ApiTester.Grpc,
    src/ApiTester.Cli, src/ApiTester.App) and excludes test-only packages under tests/.
    Resolves SPDX license identifiers from NuGet .nuspec metadata with a reviewed fallback
    table for packages that declare file-based or legacy URL licenses.

.PARAMETER Version
    Application version for metadata.component. Defaults to <Version> in ApiTester.Cli.csproj.

.PARAMETER OutputPath
    Output CycloneDX 1.5 JSON path. Defaults to artifacts/certapi-<Version>.cdx.json.

.PARAMETER NuGetPackagesDir
    NuGet global packages folder. Defaults to $env:NUGET_PACKAGES or ~/.nuget/packages.
#>
[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$OutputPath = "",
    [string]$NuGetPackagesDir = ""
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version 1
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem

$repoRoot = Split-Path -Parent $PSScriptRoot
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

if ([string]::IsNullOrWhiteSpace($Version)) {
    $cliProj = [System.IO.File]::ReadAllText((Join-Path $repoRoot "src\ApiTester.Cli\ApiTester.Cli.csproj"))
    $m = [regex]::Match($cliProj, "<Version>([^<]+)</Version>")
    if (-not $m.Success) { throw "Could not determine <Version> from ApiTester.Cli.csproj." }
    $Version = $m.Groups[1].Value.Trim()
}

if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $OutputPath = Join-Path $repoRoot "artifacts\certapi-$Version.cdx.json"
}

if ([string]::IsNullOrWhiteSpace($NuGetPackagesDir)) {
    if (-not [string]::IsNullOrWhiteSpace($env:NUGET_PACKAGES)) {
        $NuGetPackagesDir = $env:NUGET_PACKAGES
    }
    else {
        $homeDir = if ($env:USERPROFILE) { $env:USERPROFILE } else { $env:HOME }
        $NuGetPackagesDir = Join-Path $homeDir ".nuget\packages"
    }
}

# Mirrors the reviewed SPDX license mapping in tools/build-dev-kit.ps1 for packages whose .nuspec
# uses <license type="file"> or a legacy <licenseUrl>.
$ReviewedLicences = @{
    "Microsoft.Web.WebView2"     = "BSD-3-Clause"
    "dotnet-stryker"             = "Apache-2.0"
    "System.Reflection.Metadata" = "MIT"
    "xunit.abstractions"         = "Apache-2.0"
}

$shippingProjects = @(
    "src\ApiTester.Core\ApiTester.Core.csproj",
    "src\ApiTester.Grpc\ApiTester.Grpc.csproj",
    "src\ApiTester.Cli\ApiTester.Cli.csproj",
    "src\ApiTester.App\ApiTester.App.csproj"
)

function Get-NuspecMetadata {
    param([string]$PkgId, [string]$PkgVer, [string]$PackagesRoot)

    $idLower = $PkgId.ToLowerInvariant()
    $verLower = $PkgVer.ToLowerInvariant()
    $pkgDir = Join-Path (Join-Path $PackagesRoot $idLower) $verLower

    $nuspecXml = $null
    $nuspecFile = Join-Path $pkgDir "$idLower.nuspec"
    $nupkgFile = Join-Path $pkgDir "$idLower.$verLower.nupkg"

    if (Test-Path -LiteralPath $nuspecFile) {
        try { $nuspecXml = [xml][System.IO.File]::ReadAllText($nuspecFile) } catch { $nuspecXml = $null }
    }
    elseif (Test-Path -LiteralPath $nupkgFile) {
        $zip = $null
        try {
            $zip = [System.IO.Compression.ZipFile]::OpenRead($nupkgFile)
            $entry = $zip.Entries | Where-Object { $_.FullName -like "*.nuspec" -and $_.FullName -notlike "*/*" } | Select-Object -First 1
            if ($entry) {
                $sr = New-Object System.IO.StreamReader($entry.Open())
                try { $nuspecXml = [xml]$sr.ReadToEnd() } finally { $sr.Dispose() }
            }
        }
        catch { $nuspecXml = $null }
        finally { if ($zip) { $zip.Dispose() } }
    }

    $spdx = $null
    $author = $null
    $description = $null

    if ($nuspecXml -and $nuspecXml.package -and $nuspecXml.package.metadata) {
        $meta = $nuspecXml.package.metadata
        if ($meta.PSObject.Properties["authors"] -and $meta.authors) {
            $author = "$($meta.authors)".Trim()
        }
        if ($meta.PSObject.Properties["description"] -and $meta.description) {
            $description = ("$($meta.description)" -replace "\s+", " ").Trim()
            if ($description.Length -gt 240) { $description = $description.Substring(0, 237) + "..." }
        }
        if ($meta.PSObject.Properties["license"] -and $meta.license) {
            $licNode = $meta.license
            if ($licNode -is [System.Xml.XmlElement] -and $licNode.GetAttribute("type") -eq "expression") {
                $spdx = $licNode.InnerText.Trim()
            }
        }
    }

    if ([string]::IsNullOrWhiteSpace($spdx)) {
        foreach ($key in $ReviewedLicences.Keys) {
            if ($key.Equals($PkgId, [System.StringComparison]::OrdinalIgnoreCase)) {
                $spdx = $ReviewedLicences[$key]
                break
            }
        }
    }

    $sha256 = $null
    if (Test-Path -LiteralPath $nupkgFile) {
        $sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $nupkgFile).Hash.ToLowerInvariant()
    }

    return [pscustomobject]@{
        Spdx        = $spdx
        Author      = $author
        Description = $description
        Sha256      = $sha256
    }
}

$packages = @{}
foreach ($relProj in $shippingProjects) {
    $fullProj = Join-Path $repoRoot $relProj
    if (-not (Test-Path -LiteralPath $fullProj)) { continue }

    $projDir = Split-Path -Parent $fullProj
    $assetsPath = Join-Path $projDir "obj\project.assets.json"
    if (-not (Test-Path -LiteralPath $assetsPath)) {
        Write-Host "[i] Restoring $relProj to generate project.assets.json..."
        & dotnet restore $fullProj --nologo | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "dotnet restore failed for $relProj (exit $LASTEXITCODE)." }
    }
    if (-not (Test-Path -LiteralPath $assetsPath)) {
        throw "Expected $assetsPath after restore."
    }

    $assets = [System.IO.File]::ReadAllText($assetsPath) | ConvertFrom-Json
    if (-not $assets.libraries) { continue }

    foreach ($prop in $assets.libraries.PSObject.Properties) {
        $lib = $prop.Value
        if ($lib.type -ne "package") { continue }
        $parts = $prop.Name -split "/", 2
        if ($parts.Count -ne 2) { continue }
        $pkgId = $parts[0]
        $pkgVer = $parts[1]
        $key = "$($pkgId.ToLowerInvariant())/$($pkgVer.ToLowerInvariant())"
        if (-not $packages.ContainsKey($key)) {
            $packages[$key] = [pscustomobject]@{ Id = $pkgId; Version = $pkgVer }
        }
    }
}

$components = @()
foreach ($entry in ($packages.Values | Sort-Object Id, Version)) {
    $meta = Get-NuspecMetadata -PkgId $entry.Id -PkgVer $entry.Version -PackagesRoot $NuGetPackagesDir
    $purl = "pkg:nuget/$($entry.Id)@$($entry.Version)"

    $comp = [ordered]@{
        type      = "library"
        "bom-ref" = $purl
        name      = $entry.Id
        version   = $entry.Version
        purl      = $purl
    }
    if (-not [string]::IsNullOrWhiteSpace($meta.Author)) {
        $comp["author"] = $meta.Author
    }
    if (-not [string]::IsNullOrWhiteSpace($meta.Description)) {
        $comp["description"] = $meta.Description
    }
    if (-not [string]::IsNullOrWhiteSpace($meta.Spdx)) {
        $comp["licenses"] = @(
            [ordered]@{
                expression = $meta.Spdx
            }
        )
    }
    if (-not [string]::IsNullOrWhiteSpace($meta.Sha256)) {
        $comp["hashes"] = @(
            [ordered]@{
                alg     = "SHA-256"
                content = $meta.Sha256
            }
        )
    }
    $components += $comp
}

$bom = [ordered]@{
    bomFormat    = "CycloneDX"
    specVersion  = "1.5"
    serialNumber = "urn:uuid:" + [guid]::NewGuid().ToString()
    version      = 1
    metadata     = [ordered]@{
        timestamp = [DateTimeOffset]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
        tools     = @(
            [ordered]@{
                vendor  = "Real-Fruit-Snacks"
                name    = "certapi-generate-sbom"
                version = $Version
            }
        )
        component = [ordered]@{
            type      = "application"
            "bom-ref" = "pkg:github/Real-Fruit-Snacks/certapi@$Version"
            name      = "certapi"
            version   = $Version
            purl      = "pkg:github/Real-Fruit-Snacks/certapi@$Version"
            licenses  = @(
                [ordered]@{
                    license = [ordered]@{ id = "MIT" }
                }
            )
        }
    }
    components   = $components
}

$outDir = Split-Path -Parent ([System.IO.Path]::GetFullPath($OutputPath))
if (-not [string]::IsNullOrWhiteSpace($outDir)) {
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
}
$json = (($bom | ConvertTo-Json -Depth 10) -replace "`r`n", "`n") + "`n"
[System.IO.File]::WriteAllText($OutputPath, $json, $utf8NoBom)
Write-Host "[ok] CycloneDX 1.5 SBOM written to $OutputPath ($($components.Count) shipping NuGet component(s))"
