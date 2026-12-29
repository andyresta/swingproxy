# Membuat kunci tanda tangan pembaruan SwingPRO. Cukup SEKALI.
#
#   powershell -ExecutionPolicy Bypass -File swingproxy-client\installer\make-update-key.ps1
#
# - Kunci privat ditulis ke luar repo (default: %USERPROFILE%\swingpro-update-key.pem)
#   dan disimpan sebagai secret GitHub UPDATE_SIGNING_KEY (lewat gh).
# - Kunci publik ditulis ke swingproxy-client\update-key.pub (ikut di-commit,
#   dibawa aplikasi untuk memeriksa installer sebelum dijalankan).
# Kunci yang sudah ada tidak pernah ditimpa.

param([string]$KeyFile = "$env:USERPROFILE\swingpro-update-key.pem")
$ErrorActionPreference = 'Stop'

$client = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$repo = [IO.Path]::GetFullPath((Join-Path $client '..'))
$pub = Join-Path $client 'update-key.pub'
$KeyFile = [IO.Path]::GetFullPath($KeyFile)

$openssl = (Get-Command openssl.exe -ErrorAction SilentlyContinue).Source
if (-not $openssl) {
    foreach ($c in "$env:ProgramFiles\Git\usr\bin\openssl.exe", "$env:ProgramFiles\Git\mingw64\bin\openssl.exe") {
        if (Test-Path $c) { $openssl = $c; break }
    }
}
if (-not $openssl) { throw 'openssl tidak ditemukan (biasanya ikut terpasang bersama Git for Windows).' }
if (Test-Path $KeyFile) { throw "$KeyFile sudah ada: kunci lama tidak ditimpa. Pakai -KeyFile lain, atau pindahkan file itu dulu." }
if ($KeyFile.StartsWith($repo, [StringComparison]::OrdinalIgnoreCase)) { throw 'Simpan kunci privat di luar folder repo.' }

& $openssl genpkey -algorithm ed25519 -out $KeyFile
if ($LASTEXITCODE -ne 0) { throw 'openssl genpkey gagal' }
& $openssl pkey -in $KeyFile -pubout -out $pub
if ($LASTEXITCODE -ne 0) { throw 'openssl pkey -pubout gagal' }
Write-Host "Kunci publik : $pub"
Write-Host "Kunci privat : $KeyFile"

if (Get-Command gh.exe -ErrorAction SilentlyContinue) {
    Get-Content $KeyFile -Raw | gh secret set UPDATE_SIGNING_KEY --repo andyresta/swingproxy
    if ($LASTEXITCODE -ne 0) { throw 'gh secret set gagal (sudah gh auth login?)' }
    Write-Host 'Secret UPDATE_SIGNING_KEY tersimpan di GitHub.'
} else {
    Write-Host 'gh tidak ada: buka GitHub > repo > Settings > Secrets and variables > Actions >'
    Write-Host 'New repository secret, nama UPDATE_SIGNING_KEY, isi = seluruh isi file kunci privat.'
}
Write-Host ''
Write-Host 'PENTING: simpan cadangan kunci privat di tempat aman (mis. password manager),'
Write-Host 'lalu hapus file-nya dari PC. Tanpa kunci ini, rilis berikutnya tidak bisa'
Write-Host 'dipasang lewat tombol Update (harus unduh manual). Jangan pernah di-commit.'
