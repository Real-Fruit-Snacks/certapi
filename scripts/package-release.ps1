<#
.SYNOPSIS
Builds unified release artifacts for Windows Cert API Tester:
  - Native AOT certapi CLI (win-x64, < 25 MiB) + 20 multi-call .cmd shims + certapi-studio.cmd beside msquic.dll
  - Trimmed single-file ReadyToRun certapi CLI (win-x64, standalone certapi.exe + msquic.dll)
  - WPF Desktop App (standalone ApiTester.App.exe, win-x64)
  - Standalone common-api-endpoints.txt wordlist and offline wiki handbook archive (certapi-<version>-wiki.zip)
  - CycloneDX 1.5 SBOM (certapi-<version>.cdx.json), WinGet 1.9 manifests, Scoop manifest, and SHA256SUMS.txt (Unix LF, UTF-8 no-BOM)
#>
param(
    [string]$Version = "",
    [string]$OutputDir = ".\dist\release",
    [switch]$SkipDesktop,
    [switch]$SkipR2R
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

    $aotDir = Join-Path $absOut "certapi-aot-win-x64"
    Write-Host "[1/4] Publishing Native AOT certapi CLI v$Version..." -ForegroundColor Cyan
    dotnet publish src\ApiTester.Cli\ApiTester.Cli.csproj -c Release -r win-x64 -p:CertapiAot=true -p:Version=$Version -warnaserror -o $aotDir
    if ($LASTEXITCODE -ne 0) { throw "Native AOT publish failed." }

    # Emit tiny zero-bloat .cmd shims beside certapi.exe & msquic.dll (ZIP-safe: Compress-Archive
    # would otherwise dereference NTFS hardlinks and duplicate the binary 20x).
    $aliases = @("daemon", "serve", "mitm", "pki", "tui", "guard", "twin", "audit", "map", "bench", "mock", "grpc", "trace", "ui", "batch", "inspect", "workspace", "cassette", "diff-env", "graphql")
    $studioShimContent = "@echo off`r`n`"%~dp0certapi.exe`" ui --webview %*`r`n"
    foreach ($cmd in $aliases) {
        $shimPath = Join-Path $aotDir "certapi-$cmd.cmd"
        $shimContent = "@echo off`r`n`"%~dp0certapi.exe`" $cmd %*`r`n"
        [System.IO.File]::WriteAllText($shimPath, $shimContent, [System.Text.Encoding]::ASCII)
    }
    [System.IO.File]::WriteAllText((Join-Path $aotDir "certapi-studio.cmd"), $studioShimContent, [System.Text.Encoding]::ASCII)

    if (-not $SkipR2R) {
        $r2rDir = Join-Path $absOut "certapi-r2r-win-x64"
        Write-Host "[2/4] Publishing trimmed ReadyToRun certapi CLI v$Version..." -ForegroundColor Cyan
        dotnet publish src\ApiTester.Cli\ApiTester.Cli.csproj -c Release -r win-x64 --self-contained true -p:Version=$Version -warnaserror -o $r2rDir
        if ($LASTEXITCODE -ne 0) { throw "R2R publish failed." }
    }

    if (-not $SkipDesktop) {
        $appDir = Join-Path $absOut "ApiTester-App-win-x64"
        Write-Host "[3/4] Publishing WPF desktop app v$Version..." -ForegroundColor Cyan
        dotnet publish src\ApiTester.App\ApiTester.App.csproj -c Release -r win-x64 --self-contained true -p:Version=$Version -warnaserror -o $appDir
        if ($LASTEXITCODE -ne 0) { throw "Desktop publish failed." }
    }

    Write-Host "[4/4] Staging standalone binaries, zip archives, Scoop manifest, and SHA256SUMS.txt..." -ForegroundColor Cyan

    # The zips carry what runs, not debug symbols (the AOT certapi.pdb alone is ~98 MB) or the
    # WebView2 SDK API docs (Microsoft.Web.WebView2.*.xml). The R2R zip gets the same .cmd shims as the AOT zip.
    $publishDirs = @($aotDir)
    if (-not $SkipR2R) { $publishDirs += $r2rDir }
    if (-not $SkipDesktop) { $publishDirs += $appDir }
    foreach ($dir in $publishDirs) {
        Get-ChildItem -Path $dir -File | Where-Object { $_.Extension -eq ".pdb" -or $_.Name -like "Microsoft.Web.WebView2.*.xml" } | Remove-Item -Force
    }
    if (-not $SkipR2R) {
        foreach ($cmd in $aliases) {
            $shimContent = "@echo off`r`n`"%~dp0certapi.exe`" $cmd %*`r`n"
            [System.IO.File]::WriteAllText((Join-Path $r2rDir "certapi-$cmd.cmd"), $shimContent, [System.Text.Encoding]::ASCII)
        }
        [System.IO.File]::WriteAllText((Join-Path $r2rDir "certapi-studio.cmd"), $studioShimContent, [System.Text.Encoding]::ASCII)
    }
    $releaseAssets = @()

    # Stage standalone release binaries for direct download & `certapi update`.
    $cliSrc = if (-not $SkipR2R) { Join-Path $absOut "certapi-r2r-win-x64\certapi.exe" } else { Join-Path $aotDir "certapi.exe" }
    $cliOut = Join-Path $absOut "certapi.exe"
    Copy-Item -Force $cliSrc $cliOut
    $releaseAssets += $cliOut

    if (-not $SkipDesktop) {
        $appOut = Join-Path $absOut "ApiTester.App.exe"
        Copy-Item -Force (Join-Path $absOut "ApiTester-App-win-x64\ApiTester.App.exe") $appOut
        $releaseAssets += $appOut
    }

    $quicSrc = Join-Path $aotDir "msquic.dll"
    if (Test-Path $quicSrc) {
        $quicOut = Join-Path $absOut "msquic.dll"
        Copy-Item -Force $quicSrc $quicOut
        $releaseAssets += $quicOut
    }

    $wlSrc = Join-Path $repoRoot "wordlists\common-api-endpoints.txt"
    if (Test-Path $wlSrc) {
        $wlOut = Join-Path $absOut "common-api-endpoints.txt"
        Copy-Item -Force $wlSrc $wlOut
        $releaseAssets += $wlOut
    }

    $aotZip = Join-Path $absOut "certapi-$Version-win-x64-aot.zip"
    if (Test-Path $aotZip) { Remove-Item -Force $aotZip }
    Compress-Archive -Path "$aotDir\*" -DestinationPath $aotZip
    $releaseAssets += $aotZip

    if (-not $SkipR2R) {
        $r2rZip = Join-Path $absOut "certapi-$Version-win-x64-r2r.zip"
        if (Test-Path $r2rZip) { Remove-Item -Force $r2rZip }
        Compress-Archive -Path "$absOut\certapi-r2r-win-x64\*" -DestinationPath $r2rZip
        $releaseAssets += $r2rZip
    }

    if (-not $SkipDesktop) {
        $appZip = Join-Path $absOut "certapi-$Version-win-x64-app.zip"
        if (Test-Path $appZip) { Remove-Item -Force $appZip }
        Compress-Archive -Path "$absOut\ApiTester-App-win-x64\*" -DestinationPath $appZip
        $releaseAssets += $appZip
    }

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

    $buildObsidianPy = Join-Path $repoRoot "tools\build-obsidian-plugin.py"
    if (Test-Path -LiteralPath $buildObsidianPy) {
        $obsidianStage = Join-Path $absOut "obsidian-plugin-stage"
        $obsidianZip = Join-Path $absOut "certapi-$Version-obsidian-plugin.zip"
        $pyCmd = if (Get-Command python -ErrorAction SilentlyContinue) { "python" } elseif (Get-Command python3 -ErrorAction SilentlyContinue) { "python3" } elseif (Get-Command py -ErrorAction SilentlyContinue) { "py" } else { $null }
        if (-not $pyCmd) {
            throw "Python 3 (python, python3, or py) is required to build certapi-$Version-obsidian-plugin.zip."
        }
        if (Test-Path $obsidianStage) { Remove-Item -Recurse -Force $obsidianStage }
        if (Test-Path $obsidianZip) { Remove-Item -Force $obsidianZip }
        & $pyCmd $buildObsidianPy --version $Version --out-dir $obsidianStage --out-zip $obsidianZip
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $obsidianZip)) { throw "build-obsidian-plugin.py failed." }
        $releaseAssets += $obsidianZip
    }

    # Build Scoop manifest (matching release.yml layout with checkver + autoupdate + shortcuts).
    $baseUrl = "https://github.com/Real-Fruit-Snacks/certapi/releases/download/v$Version"
    $scoopUrls = @()
    $scoopHashes = @()
    $autoUrls = @()
    $cliHash = (Get-FileHash -Algorithm SHA256 -Path $cliOut).Hash.ToLowerInvariant()
    $scoopUrls += "$baseUrl/certapi.exe"
    $scoopHashes += $cliHash
    $autoUrls += 'https://github.com/Real-Fruit-Snacks/certapi/releases/download/v$version/certapi.exe'

    if (-not $SkipDesktop) {
        $appHash = (Get-FileHash -Algorithm SHA256 -Path (Join-Path $absOut "ApiTester.App.exe")).Hash.ToLowerInvariant()
        $scoopUrls += "$baseUrl/ApiTester.App.exe"
        $scoopHashes += $appHash
        $autoUrls += 'https://github.com/Real-Fruit-Snacks/certapi/releases/download/v$version/ApiTester.App.exe'
    }
    if (Test-Path (Join-Path $absOut "msquic.dll")) {
        $quicHash = (Get-FileHash -Algorithm SHA256 -Path (Join-Path $absOut "msquic.dll")).Hash.ToLowerInvariant()
        $scoopUrls += "$baseUrl/msquic.dll"
        $scoopHashes += $quicHash
        $autoUrls += 'https://github.com/Real-Fruit-Snacks/certapi/releases/download/v$version/msquic.dll'
    }

    $scoopObj = [ordered]@{
        version      = $Version
        description  = "mTLS API client for the Windows certificate store"
        homepage     = "https://github.com/Real-Fruit-Snacks/certapi"
        license      = "MIT"
        architecture = [ordered]@{
            "64bit" = [ordered]@{
                url  = $scoopUrls
                hash = $scoopHashes
            }
        }
        bin          = "certapi.exe"
        checkver     = "github"
        autoupdate   = [ordered]@{
            architecture = [ordered]@{
                "64bit" = [ordered]@{
                    url = $autoUrls
                }
            }
            hash = [ordered]@{
                url = '$baseurl/SHA256SUMS.txt'
            }
        }
    }
    if (-not $SkipDesktop) {
        $scoopObj["shortcuts"] = @(, @("ApiTester.App.exe", "CertAPI"))
    }
    $scoopPath = Join-Path $absOut "certapi.json"
    $scoopJson = (($scoopObj | ConvertTo-Json -Depth 8) -replace "`r`n", "`n") + "`n"
    [System.IO.File]::WriteAllText($scoopPath, $scoopJson, $utf8NoBom)
    $releaseAssets += $scoopPath

    $sbomScript = Join-Path $repoRoot "tools\generate-sbom.ps1"
    if (Test-Path -LiteralPath $sbomScript) {
        $sbomPath = Join-Path $absOut "certapi-$Version.cdx.json"
        & $sbomScript -Version $Version -OutputPath $sbomPath
        if (-not (Test-Path -LiteralPath $sbomPath)) { throw "generate-sbom.ps1 did not write $sbomPath." }
        $releaseAssets += $sbomPath
    }

    $wingetScript = Join-Path $repoRoot "tools\generate-winget.ps1"
    if (-not $SkipR2R -and (Test-Path -LiteralPath $wingetScript)) {
        $wingetDir = Join-Path $absOut "winget\manifests\r\Real-Fruit-Snacks\certapi\$Version"
        & $wingetScript -Version $Version -ZipPath $r2rZip -OutputDir $wingetDir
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
