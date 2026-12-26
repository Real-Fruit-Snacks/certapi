<#
.SYNOPSIS
Builds the certapi release files:
  - certapi.exe (Native AOT, win-x64) and msquic.dll, each for direct download and `certapi update`
  - certapi-<version>-win-x64.zip: both of those plus the certapi-<command>.cmd shims
  - the common-api-endpoints.txt wordlist and the offline handbook (zip and single HTML file)
  - CycloneDX 1.5 SBOM, WinGet 1.9 manifests, Scoop manifest, and SHA256SUMS.txt (Unix LF, UTF-8 no-BOM)
#>
param(
    [string]$Version = "",
    [string]$OutputDir = ".\dist\release"
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($Version)) {
    $cliProj = [System.IO.File]::ReadAllText((Join-Path $repoRoot "src\ApiTester.Cli\ApiTester.Cli.csproj"))
    $verMatch = [regex]::Match($cliProj, "<Version>([^<]+)</Version>")
    $Version = if ($verMatch.Success) { $verMatch.Groups[1].Value.Trim() } else { throw "Missing CLI version in ApiTester.Cli.csproj" }
}
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

Push-Location $repoRoot
try {
    New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
    $absOut = (Resolve-Path $OutputDir).Path

    $exeDir = Join-Path $absOut "certapi-win-x64"
    # All of this folder goes into the zip, so nothing of an earlier build may be left in it.
    if (Test-Path -LiteralPath $exeDir) { Remove-Item -Recurse -Force -LiteralPath $exeDir }
    Write-Host "[1/2] Publishing certapi v$Version..." -ForegroundColor Cyan
    dotnet publish src\ApiTester.Cli\ApiTester.Cli.csproj -c Release -r win-x64 -p:CertapiAot=true -p:Version=$Version -warnaserror -o $exeDir
    if ($LASTEXITCODE -ne 0) { throw "Publish failed." }

    # Emit tiny zero-bloat .cmd shims beside certapi.exe & msquic.dll (ZIP-safe: Compress-Archive
    # would otherwise dereference NTFS hardlinks and duplicate the binary 18x).
    $aliases = @("daemon", "serve", "mitm", "pki", "tui", "guard", "twin", "audit", "map", "bench", "mock", "trace", "batch", "inspect", "workspace", "cassette", "diff-env", "graphql")
    foreach ($cmd in $aliases) {
        $shimPath = Join-Path $exeDir "certapi-$cmd.cmd"
        $shimContent = "@echo off`r`n`"%~dp0certapi.exe`" $cmd %*`r`n"
        [System.IO.File]::WriteAllText($shimPath, $shimContent, [System.Text.Encoding]::ASCII)
    }

    Write-Host "[2/2] Staging the exe, zip archives, Scoop manifest, and SHA256SUMS.txt..." -ForegroundColor Cyan

    # The zip carries what runs, not debug symbols (certapi.pdb alone is ~98 MB).
    Get-ChildItem -Path $exeDir -Filter "*.pdb" -File | Remove-Item -Force
    $releaseAssets = @()

    # Stage standalone release binaries for direct download & `certapi update`.
    $cliOut = Join-Path $absOut "certapi.exe"
    Copy-Item -Force (Join-Path $exeDir "certapi.exe") $cliOut
    $releaseAssets += $cliOut

    $quicSrc = Join-Path $exeDir "msquic.dll"
    $quicOut = Join-Path $absOut "msquic.dll"
    Copy-Item -Force $quicSrc $quicOut
    $releaseAssets += $quicOut

    $wlSrc = Join-Path $repoRoot "wordlists\common-api-endpoints.txt"
    if (Test-Path $wlSrc) {
        $wlOut = Join-Path $absOut "common-api-endpoints.txt"
        Copy-Item -Force $wlSrc $wlOut
        $releaseAssets += $wlOut
    }

    $exeZip = Join-Path $absOut "certapi-$Version-win-x64.zip"
    if (Test-Path $exeZip) { Remove-Item -Force $exeZip }
    Compress-Archive -Path "$exeDir\*" -DestinationPath $exeZip
    $releaseAssets += $exeZip

    $wikiSrc = Join-Path $repoRoot "wiki"
    if (Test-Path $wikiSrc) {
        $wikiStage = Join-Path $absOut "wiki"
        if (Test-Path $wikiStage) { Remove-Item -Recurse -Force $wikiStage }
        New-Item -ItemType Directory -Force -Path $wikiStage | Out-Null
        Get-ChildItem -Path $wikiSrc -Filter "*.md" -File | Copy-Item -Destination $wikiStage -Force
        $wikiZip = Join-Path $absOut "certapi-$Version-wiki.zip"
        if (Test-Path $wikiZip) { Remove-Item -Force $wikiZip }
        Compress-Archive -Path $wikiStage -DestinationPath $wikiZip
        $releaseAssets += $wikiZip

        $buildWikiPy = Join-Path $repoRoot "tools\build-wiki.py"
        if (Test-Path -LiteralPath $buildWikiPy) {
            $handbookHtml = Join-Path $absOut "certapi-$Version-handbook.html"
            $pyCmd = if (Get-Command python -ErrorAction SilentlyContinue) { "python" } elseif (Get-Command python3 -ErrorAction SilentlyContinue) { "python3" } elseif (Get-Command py -ErrorAction SilentlyContinue) { "py" } else { $null }
            if (-not $pyCmd) {
                throw "Python 3 (python, python3, or py) is required to build certapi-$Version-handbook.html."
            }
            & $pyCmd $buildWikiPy --version $Version --single-file $handbookHtml
            if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $handbookHtml)) { throw "build-wiki.py --single-file failed." }
            $releaseAssets += $handbookHtml
        }
    }

    # Build Scoop manifest (with checkver + autoupdate).
    $baseUrl = "https://github.com/Real-Fruit-Snacks/certapi/releases/download/v$Version"
    $autoUrl = 'https://github.com/Real-Fruit-Snacks/certapi/releases/download/v$version'
    $scoopFiles = "certapi.exe", "msquic.dll"
    $scoopObj = [ordered]@{
        version      = $Version
        description  = "mTLS API client for the Windows certificate store"
        homepage     = "https://github.com/Real-Fruit-Snacks/certapi"
        license      = "MIT"
        architecture = [ordered]@{
            "64bit" = [ordered]@{
                url  = @($scoopFiles | ForEach-Object { "$baseUrl/$_" })
                hash = @($scoopFiles | ForEach-Object { (Get-FileHash -Algorithm SHA256 -Path (Join-Path $absOut $_)).Hash.ToLowerInvariant() })
            }
        }
        bin          = "certapi.exe"
        checkver     = "github"
        autoupdate   = [ordered]@{
            architecture = [ordered]@{
                "64bit" = [ordered]@{
                    url = @($scoopFiles | ForEach-Object { "$autoUrl/$_" })
                }
            }
            hash = [ordered]@{
                url = '$baseurl/SHA256SUMS.txt'
            }
        }
    }
    $scoopPath = Join-Path $absOut "certapi.json"
    $scoopJson = (($scoopObj | ConvertTo-Json -Depth 8) -replace "`r`n", "`n") + "`n"
    [System.IO.File]::WriteAllText($scoopPath, $scoopJson, $utf8NoBom)
    $releaseAssets += $scoopPath

    $sbomScript = Join-Path $repoRoot "tools\generate-sbom.ps1"
    if (Test-Path -LiteralPath $sbomScript) {
        $sbomPath = Join-Path $absOut "certapi-$Version.cdx.json"
        & $sbomScript -ExeDir $exeDir -Version $Version -OutputPath $sbomPath
        if (-not (Test-Path -LiteralPath $sbomPath)) { throw "generate-sbom.ps1 did not write $sbomPath." }
        $releaseAssets += $sbomPath
    }

    $wingetScript = Join-Path $repoRoot "tools\generate-winget.ps1"
    if (Test-Path -LiteralPath $wingetScript) {
        $wingetDir = Join-Path $absOut "winget\manifests\r\Real-Fruit-Snacks\certapi\$Version"
        & $wingetScript -Version $Version -ZipPath $exeZip -OutputDir $wingetDir
    }

    $sumsFile = Join-Path $absOut "SHA256SUMS.txt"
    $lines = foreach ($a in $releaseAssets) {
        $hash = (Get-FileHash -Algorithm SHA256 -Path $a).Hash.ToLowerInvariant()
        "$hash  $(Split-Path -Leaf $a)"
    }
    [System.IO.File]::WriteAllText($sumsFile, (($lines -join "`n") + "`n"), $utf8NoBom)

    Write-Host "Release artifacts, certapi.json, and SHA256SUMS.txt written to $absOut" -ForegroundColor Green
}
finally {
    Pop-Location
}
