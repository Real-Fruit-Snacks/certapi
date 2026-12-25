<#
.SYNOPSIS
    Generates a deterministic CycloneDX 1.5 JSON SBOM of what certapi.exe ships: the NuGet packages
    in src/, the .NET runtime compiled into it, and msquic.dll.

.DESCRIPTION
    Restores ONLY the shipping source projects (src/ApiTester.Core,
    src/ApiTester.Cli) into an isolated temporary intermediate folder so
    prior test or Native AOT builds never pollute obj/project.assets.json. Excludes test-only
    packages under tests/ and build-time-only compiler/linker tool packages, resolves SPDX
    license identifiers from .nuspec metadata (with a reviewed fallback table), and emits both components and the CycloneDX dependencies graph.
    The runtime version comes from the project itself, and msquic.dll's version and hash from the published file.

.PARAMETER ExeDir
    The folder certapi.exe was published to, with msquic.dll in it.

.PARAMETER Version
    Application version for metadata.component. Defaults to <Version> in ApiTester.Cli.csproj.

.PARAMETER OutputPath
    Output CycloneDX 1.5 JSON path. Defaults to artifacts/certapi-<Version>.cdx.json.

.PARAMETER NuGetPackagesDir
    NuGet global packages folder. Defaults to $env:NUGET_PACKAGES or ~/.nuget/packages.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ExeDir,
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
$Version = $Version.Trim().TrimStart("v", "V")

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

# Reviewed SPDX licenses for packages whose .nuspec
# uses <license type="file"> or a legacy <licenseUrl>.
$ReviewedLicences = @{
    "Microsoft.Web.WebView2"     = "BSD-3-Clause"
    "dotnet-stryker"             = "Apache-2.0"
    "System.Reflection.Metadata" = "MIT"
    "xunit.abstractions"         = "Apache-2.0"
}

# Build-time SDK compiler/trimmer tooling packages that are never shipped as runtime libraries.
$BuildOnlyPrefixes = @(
    "Microsoft.DotNet.ILCompiler",
    "Microsoft.NET.ILLink",
    "runtime.win-x64.Microsoft.DotNet.ILCompiler",
    "runtime.linux-x64.Microsoft.DotNet.ILCompiler",
    "runtime.osx-arm64.Microsoft.DotNet.ILCompiler"
)

function Test-IsBuildOnlyPackage {
    param([string]$PkgId)
    foreach ($prefix in $BuildOnlyPrefixes) {
        if ($PkgId.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

$shippingProjects = @(
    "src\ApiTester.Core\ApiTester.Core.csproj",
    "src\ApiTester.Cli\ApiTester.Cli.csproj"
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
$depGraph = @{}
$rootDependsOn = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::Ordinal)

$tempObjRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("certapi-sbom-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Force -Path $tempObjRoot | Out-Null

try {
    foreach ($relProj in $shippingProjects) {
        $fullProj = Join-Path $repoRoot $relProj
        if (-not (Test-Path -LiteralPath $fullProj)) { continue }

        # Isolated .NET SDK ArtifactsPath restore so every shipping project gets its own
        # obj/<ProjectName>/project.assets.json without racing or reading stale AOT/test state.
        $restoreOut = & dotnet restore $fullProj --nologo --force "-p:UseArtifactsOutput=true" "-p:ArtifactsPath=$tempObjRoot" 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "dotnet restore failed for $relProj (exit $LASTEXITCODE): $($restoreOut -join "`n")"
        }
    }

    $assetsFiles = @(Get-ChildItem -LiteralPath (Join-Path $tempObjRoot "obj") -Recurse -Filter "project.assets.json" -File | Sort-Object FullName)
    if ($assetsFiles.Count -eq 0) {
        throw "No project.assets.json files produced under $tempObjRoot\obj."
    }

    foreach ($af in $assetsFiles) {
        $assets = [System.IO.File]::ReadAllText($af.FullName) | ConvertFrom-Json
        if (-not $assets.targets) { continue }

        # Build canonical id -> purl lookup from targets
        $targetPkgLookup = @{}
        foreach ($targetProp in $assets.targets.PSObject.Properties) {
            $targetObj = $targetProp.Value
            if (-not $targetObj) { continue }
            foreach ($libProp in $targetObj.PSObject.Properties) {
                $lib = $libProp.Value
                if ($lib.type -ne "package") { continue }
                $parts = $libProp.Name -split "/", 2
                if ($parts.Count -ne 2) { continue }
                $pkgId = $parts[0]
                $pkgVer = $parts[1]
                if (Test-IsBuildOnlyPackage $pkgId) { continue }

                $key = "$($pkgId.ToLowerInvariant())/$($pkgVer.ToLowerInvariant())"
                $purl = "pkg:nuget/$pkgId@$pkgVer"
                $targetPkgLookup[$pkgId.ToLowerInvariant()] = $purl
                if (-not $packages.ContainsKey($key)) {
                    $packages[$key] = [pscustomobject]@{ Id = $pkgId; Version = $pkgVer; Purl = $purl }
                }
                if (-not $depGraph.ContainsKey($purl)) {
                    $depGraph[$purl] = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::Ordinal)
                }
            }
        }

        # Populate direct project dependencies and package-to-package dependency edges
        if ($assets.project -and $assets.project.frameworks) {
            foreach ($fwProp in $assets.project.frameworks.PSObject.Properties) {
                $fwObj = $fwProp.Value
                if ($fwObj.PSObject.Properties["dependencies"] -and $fwObj.dependencies) {
                    foreach ($dp in $fwObj.dependencies.PSObject.Properties) {
                        $depIdLower = $dp.Name.ToLowerInvariant()
                        if ($targetPkgLookup.ContainsKey($depIdLower)) {
                            [void]$rootDependsOn.Add($targetPkgLookup[$depIdLower])
                        }
                    }
                }
            }
        }

        foreach ($targetProp in $assets.targets.PSObject.Properties) {
            $targetObj = $targetProp.Value
            if (-not $targetObj) { continue }
            foreach ($libProp in $targetObj.PSObject.Properties) {
                $lib = $libProp.Value
                if ($lib.type -ne "package") { continue }
                $parts = $libProp.Name -split "/", 2
                if ($parts.Count -ne 2) { continue }
                $pkgId = $parts[0]
                $pkgVer = $parts[1]
                if (Test-IsBuildOnlyPackage $pkgId) { continue }
                $purl = "pkg:nuget/$pkgId@$pkgVer"

                if ($lib.PSObject.Properties["dependencies"] -and $lib.dependencies) {
                    foreach ($dp in $lib.dependencies.PSObject.Properties) {
                        $depIdLower = $dp.Name.ToLowerInvariant()
                        if ($targetPkgLookup.ContainsKey($depIdLower)) {
                            [void]$depGraph[$purl].Add($targetPkgLookup[$depIdLower])
                        }
                    }
                }
            }
        }
    }
}
finally {
    Remove-Item -LiteralPath $tempObjRoot -Recurse -Force -ErrorAction SilentlyContinue
}

# The .NET runtime, as MSBuild resolves it. The native build takes the pack below, which has the same version.
$frameworkPack = "Microsoft.NETCore.App.Runtime.win-x64"
$aotPack = "Microsoft.NETCore.App.Runtime.NativeAOT.win-x64"
$cliProj = Join-Path $repoRoot "src\ApiTester.Cli\ApiTester.Cli.csproj"
$packsOut = (& dotnet msbuild $cliProj -nologo -t:ProcessFrameworkReferences -getItem:RuntimePack `
    -p:Configuration=Release -p:RuntimeIdentifier=win-x64 -p:SelfContained=true) -join "`n"
if ($LASTEXITCODE -ne 0) { throw "could not read the runtime pack of $cliProj (exit $LASTEXITCODE): $packsOut" }
$pack = @(($packsOut.Substring($packsOut.IndexOf("{")) | ConvertFrom-Json).Items.RuntimePack | Where-Object { $_.Identity -eq $frameworkPack })
if ($pack.Count -ne 1) { throw "expected one $frameworkPack pack, found $($pack.Count)" }
$runtimeVersion = $pack[0].NuGetPackageVersion
if (-not (Test-Path -LiteralPath (Join-Path $NuGetPackagesDir "$($aotPack.ToLowerInvariant())\$runtimeVersion"))) {
    throw "$aotPack $runtimeVersion is not in $NuGetPackagesDir, so certapi.exe was not built with it. Publish it first."
}
$quicFile = Join-Path $ExeDir "msquic.dll"
$quicVersion = [regex]::Match((Get-Item -LiteralPath $quicFile).VersionInfo.ProductVersion, "^\d+\.\d+\.\d+").Value
if (-not $quicVersion) { throw "$quicFile has no version" }

function Add-Shipped {
    param([string]$Id, [string]$Ver)
    $purl = "pkg:nuget/$Id@$Ver"
    $packages["$($Id.ToLowerInvariant())/$Ver"] = [pscustomobject]@{ Id = $Id; Version = $Ver; Purl = $purl }
    $depGraph[$purl] = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::Ordinal)
    [void]$rootDependsOn.Add($purl)
}
# Security advisories for .NET and for its msquic.dll name the second and third package, so those are
# the names a scanner can match.
$quicPack = "Microsoft.Native.Quic.MsQuic.Schannel"
Add-Shipped $aotPack $runtimeVersion
Add-Shipped $frameworkPack $runtimeVersion
Add-Shipped $quicPack $quicVersion
$shipped = @{
    $aotPack       = @{ Description = "The .NET runtime compiled into certapi.exe" }
    $frameworkPack = @{ Description = "The same .NET runtime, under the package name that security advisories use" }
    $quicPack      = @{ Description = "msquic.dll beside certapi.exe, as the .NET runtime ships it; the hash is the file's"
                        Sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $quicFile).Hash.ToLowerInvariant() }
}

$components = @()
foreach ($entry in ($packages.Values | Sort-Object Id, Version)) {
    $meta = Get-NuspecMetadata -PkgId $entry.Id -PkgVer $entry.Version -PackagesRoot $NuGetPackagesDir
    if ($shipped.ContainsKey($entry.Id)) {
        $meta.Author = "Microsoft"
        $meta.Spdx = "MIT"
        $meta.Description = $shipped[$entry.Id].Description
        if ($shipped[$entry.Id].Sha256) { $meta.Sha256 = $shipped[$entry.Id].Sha256 }
    }
    $comp = [ordered]@{
        type      = "library"
        "bom-ref" = $entry.Purl
        name      = $entry.Id
        version   = $entry.Version
        purl      = $entry.Purl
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

$appRef = "pkg:github/Real-Fruit-Snacks/certapi@$Version"
$dependencies = @(
    [ordered]@{
        ref       = $appRef
        dependsOn = @($rootDependsOn | Sort-Object)
    }
)
foreach ($purl in ($depGraph.Keys | Sort-Object)) {
    $dependencies += [ordered]@{
        ref       = $purl
        dependsOn = @($depGraph[$purl] | Sort-Object)
    }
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
            "bom-ref" = $appRef
            name      = "certapi"
            version   = $Version
            purl      = $appRef
            licenses  = @(
                [ordered]@{
                    license = [ordered]@{ id = "MIT" }
                }
            )
        }
    }
    components   = $components
    dependencies = $dependencies
}

$outDir = Split-Path -Parent ([System.IO.Path]::GetFullPath($OutputPath))
if (-not [string]::IsNullOrWhiteSpace($outDir)) {
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
}
$json = (($bom | ConvertTo-Json -Depth 10) -replace "`r`n", "`n") + "`n"
[System.IO.File]::WriteAllText($OutputPath, $json, $utf8NoBom)
Write-Host "[ok] CycloneDX 1.5 SBOM written to $OutputPath ($($components.Count) component(s), .NET $runtimeVersion, MsQuic $quicVersion)"
