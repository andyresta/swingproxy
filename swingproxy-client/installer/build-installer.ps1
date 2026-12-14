# Builds swingpro.exe (release) and the Windows installer.
#   powershell -ExecutionPolicy Bypass -File installer\build-installer.ps1
# Result: ..\dist\SwingPRO-Setup-<version>.exe (the "dist" folder next to swingproxy-client)
$ErrorActionPreference = 'Stop'
$client = Split-Path $PSScriptRoot -Parent
Set-Location $client

# Version from the workspace Cargo.toml ([workspace.package] version = "x.y.z").
$version = (Select-String -Path Cargo.toml -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1).Matches[0].Groups[1].Value
Write-Host "==> SwingPRO $version"
# Windows file version: numbers only (0.2.8-1 -> 0.2.8.1).
$fileVersion = ($version -replace '-', '.') -replace '[^0-9.]', ''


$wintun = Join-Path $PSScriptRoot 'wintun.dll'
if (-not (Test-Path $wintun)) {
    throw "installer\wintun.dll tidak ada. Unduh wintun dari https://www.wintun.net, lalu salin bin\amd64\wintun.dll ke folder installer."
}

$iscc = @("$env:ProgramFiles\Inno Setup 7\ISCC.exe", "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
          "$env:ProgramFiles\Inno Setup 6\ISCC.exe", "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe") |
        Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) { $iscc = (Get-Command ISCC.exe -ErrorAction SilentlyContinue).Source }
if (-not $iscc) { throw 'Inno Setup (ISCC.exe) tidak ditemukan.' }

Write-Host '==> cargo build --release'
cargo build --release -p swingproxy-app -p swingproxy-cli -p swingproxy-svc
if ($LASTEXITCODE -ne 0) { throw 'cargo build gagal' }

Write-Host "==> Inno Setup: $iscc"
& $iscc /Q "/DAppVersion=$version" "/DFileVersion=$fileVersion" (Join-Path $PSScriptRoot 'swingpro.iss')
if ($LASTEXITCODE -ne 0) { throw 'ISCC gagal' }

$out = Join-Path (Split-Path $client -Parent) "dist\SwingPRO-Setup-$version.exe"
Write-Host "==> Selesai: $out ($([math]::Round((Get-Item $out).Length / 1MB, 1)) MB)"
