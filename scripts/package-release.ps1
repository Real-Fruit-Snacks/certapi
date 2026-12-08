<#
.SYNOPSIS
Builds unified release artifacts for Windows Cert API Tester:
  - Native AOT certapi CLI (win-x64, < 20 MB)
  - Trimmed single-file ReadyToRun certapi CLI (win-x64)
  - WPF Desktop App (ApiTester.App.exe, win-x64)
  - Multi-call shim layout (certapi-daemon, certapi-serve, certapi-mitm, certapi-pki, certapi-tui, etc.)
  - SHA256SUMS.txt + Scoop manifest JSON snippet
#>
param(
    [string]$Version = "2.0.0",
    [string]$OutputDir = ".\dist\release",
    [switch]$SkipDesktop,
    [switch]$SkipR2R
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
    $absOut = (Resolve-Path $OutputDir).Path

    $aotDir = Join-Path $absOut "certapi-aot-win-x64"
    Write-Host "[1/4] Publishing Native AOT certapi CLI..." -ForegroundColor Cyan
    dotnet publish src\ApiTester.Cli\ApiTester.Cli.csproj -c Release -r win-x64 -p:CertapiAot=true -warnaserror -o $aotDir
    if ($LASTEXITCODE -ne 0) { throw "Native AOT publish failed." }

    # Create zero-bloat multi-call hardlinks alongside the AOT binary.
    $aotExe = Join-Path $aotDir "certapi.exe"
    $aliases = @("certapi-daemon", "certapi-serve", "certapi-mitm", "certapi-pki", "certapi-tui", "certapi-guard", "certapi-twin", "certapi-audit", "certapi-map")
    $linksDir = Join-Path $aotDir "bin"
    New-Item -ItemType Directory -Force -Path $linksDir | Out-Null
    foreach ($alias in $aliases) {
        $linkPath = Join-Path $linksDir "$alias.exe"
        if (Test-Path $linkPath) { Remove-Item -Force $linkPath }
        New-Item -ItemType HardLink -Path $linkPath -Target $aotExe | Out-Null
    }

    if (-not $SkipR2R) {
        $r2rDir = Join-Path $absOut "certapi-r2r-win-x64"
        Write-Host "[2/4] Publishing trimmed ReadyToRun certapi CLI..." -ForegroundColor Cyan
        dotnet publish src\ApiTester.Cli\ApiTester.Cli.csproj -c Release -r win-x64 --self-contained true -warnaserror -o $r2rDir
        if ($LASTEXITCODE -ne 0) { throw "R2R publish failed." }
    }

    if (-not $SkipDesktop) {
        $appDir = Join-Path $absOut "ApiTester-App-win-x64"
        Write-Host "[3/4] Publishing WPF desktop app..." -ForegroundColor Cyan
        dotnet publish src\ApiTester.App\ApiTester.App.csproj -c Release -r win-x64 --self-contained true -warnaserror -o $appDir
        if ($LASTEXITCODE -ne 0) { throw "Desktop publish failed." }
    }

    Write-Host "[4/4] Generating zip archives and SHA256SUMS.txt..." -ForegroundColor Cyan
    $archives = @()
    $aotZip = Join-Path $absOut "certapi-$Version-win-x64-aot.zip"
    if (Test-Path $aotZip) { Remove-Item -Force $aotZip }
    Compress-Archive -Path "$aotDir\*" -DestinationPath $aotZip
    $archives += $aotZip

    if (-not $SkipR2R) {
        $r2rZip = Join-Path $absOut "certapi-$Version-win-x64-r2r.zip"
        if (Test-Path $r2rZip) { Remove-Item -Force $r2rZip }
        Compress-Archive -Path "$absOut\certapi-r2r-win-x64\*" -DestinationPath $r2rZip
        $archives += $r2rZip
    }

    if (-not $SkipDesktop) {
        $appZip = Join-Path $absOut "windows-cert-api-tester-$Version-win-x64-app.zip"
        if (Test-Path $appZip) { Remove-Item -Force $appZip }
        Compress-Archive -Path "$absOut\ApiTester-App-win-x64\*" -DestinationPath $appZip
        $archives += $appZip
    }

    $sumsFile = Join-Path $absOut "SHA256SUMS.txt"
    $lines = foreach ($a in $archives) {
        $hash = (Get-FileHash -Algorithm SHA256 -Path $a).Hash.ToLowerInvariant()
        "$hash  $(Split-Path -Leaf $a)"
    }
    Set-Content -Path $sumsFile -Value $lines -Encoding ASCII
    Write-Host "Release artifacts written to $absOut" -ForegroundColor Green
}
finally {
    Pop-Location
}
