<#
.SYNOPSIS
Builds unified release artifacts for Windows Cert API Tester:
  - Native AOT certapi CLI (win-x64, < 20 MB) + zero-bloat .cmd multi-call shims beside msquic.dll
  - Trimmed single-file ReadyToRun certapi CLI (win-x64)
  - WPF Desktop App (ApiTester.App.exe, win-x64)
  - SHA256SUMS.txt + Scoop manifest (certapi.json)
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
    $Version = if ($verMatch.Success) { $verMatch.Groups[1].Value.Trim() } else { "2.0.0" }
}
Push-Location $repoRoot
try {
    New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
    $absOut = (Resolve-Path $OutputDir).Path

    $aotDir = Join-Path $absOut "certapi-aot-win-x64"
    Write-Host "[1/4] Publishing Native AOT certapi CLI v$Version..." -ForegroundColor Cyan
    dotnet publish src\ApiTester.Cli\ApiTester.Cli.csproj -c Release -r win-x64 -p:CertapiAot=true -p:Version=$Version -warnaserror -o $aotDir
    if ($LASTEXITCODE -ne 0) { throw "Native AOT publish failed." }

    # Emit tiny zero-bloat .cmd shims beside certapi.exe & msquic.dll (ZIP-safe: Compress-Archive
    # would otherwise dereference NTFS hardlinks and duplicate the binary 14x).
    $aliases = @("daemon", "serve", "mitm", "pki", "tui", "guard", "twin", "audit", "map", "bench", "mock", "grpc", "trace", "ui")
    foreach ($cmd in $aliases) {
        $shimPath = Join-Path $aotDir "certapi-$cmd.cmd"
        $shimContent = "@echo off`r`n`"%~dp0certapi.exe`" $cmd %*`r`n"
        [System.IO.File]::WriteAllText($shimPath, $shimContent, [System.Text.Encoding]::ASCII)
    }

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

    Write-Host "[4/4] Generating zip archives, SHA256SUMS.txt, and Scoop manifest..." -ForegroundColor Cyan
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
        $appZip = Join-Path $absOut "certapi-$Version-win-x64-app.zip"
        if (Test-Path $appZip) { Remove-Item -Force $appZip }
        Compress-Archive -Path "$absOut\ApiTester-App-win-x64\*" -DestinationPath $appZip
        $archives += $appZip
    }

    $sumsFile = Join-Path $absOut "SHA256SUMS.txt"
    $aotHash = ""
    $lines = foreach ($a in $archives) {
        $hash = (Get-FileHash -Algorithm SHA256 -Path $a).Hash.ToLowerInvariant()
        if ($a -eq $aotZip) { $aotHash = $hash }
        "$hash  $(Split-Path -Leaf $a)"
    }
    Set-Content -Path $sumsFile -Value $lines -Encoding ASCII

    # Generate Scoop manifest using the single AOT binary + multi-call shims.
    $binList = @("certapi.exe") + ($aliases | ForEach-Object { "certapi-$_.cmd" })
    $scoopObj = [ordered]@{
        version     = $Version
        description = "Native AOT Windows mTLS API tester, embedded web UI, gateway, local PKI lab, ETW TLS tracer, security auditor, MITM proxy, and portal mapper"
        homepage    = "https://github.com/Real-Fruit-Snacks/certapi"
        license     = "MIT"
        architecture = [ordered]@{
            "64bit" = [ordered]@{
                url  = "https://github.com/Real-Fruit-Snacks/certapi/releases/download/v$Version/certapi-$Version-win-x64-aot.zip"
                hash = $aotHash
            }
        }
        bin = $binList
    }
    $scoopPath = Join-Path $absOut "certapi.json"
    ($scoopObj | ConvertTo-Json -Depth 6) | Set-Content -Path $scoopPath -Encoding UTF8
    Write-Host "Release artifacts, SHA256SUMS.txt, and certapi.json written to $absOut" -ForegroundColor Green
}
finally {
    Pop-Location
}
