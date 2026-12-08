# Draws the SwingPRO logo (same shape as widgets::logo) and writes
# app\assets\swingpro.ico with PNG images of 16..256 px.
#   powershell -ExecutionPolicy Bypass -File installer\make-icon.ps1
Add-Type -AssemblyName System.Drawing
$out = Join-Path $PSScriptRoot '..\app\assets\swingpro.ico'
New-Item -ItemType Directory -Force (Split-Path $out) | Out-Null

function New-LogoPng([int]$n) {
    $bmp = New-Object System.Drawing.Bitmap $n, $n
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'
    $g.Clear([System.Drawing.Color]::Transparent)
    $r = $n / 2.0
    $c = $r
    $indigo = [System.Drawing.Color]::FromArgb(255, 0x4F, 0x46, 0xE5)
    $g.FillEllipse((New-Object System.Drawing.SolidBrush $indigo), 0.5, 0.5, $n - 1.0, $n - 1.0)
    # Arc: radius 0.62r, from 171 deg sweeping 198 deg (over the top), width 0.2r.
    $pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::White), ([single]($r * 0.2))
    $pen.StartCap = 'Round'; $pen.EndCap = 'Round'
    $ar = $r * 0.62
    $g.DrawArc($pen, [single]($c - $ar), [single]($c - $ar), [single]($ar * 2), [single]($ar * 2), [single]171, [single]198)
    $dr = $r * 0.2
    $g.FillEllipse([System.Drawing.Brushes]::White, [single]($c - $dr), [single]($c - $dr), [single]($dr * 2), [single]($dr * 2))
    $g.Dispose()
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    , $ms.ToArray()
}

$sizes = 16, 20, 24, 32, 40, 48, 64, 128, 256
$images = foreach ($s in $sizes) { , (New-LogoPng $s) }
$fs = [System.IO.File]::Create($out)
$w = New-Object System.IO.BinaryWriter $fs
$w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $s = $sizes[$i]; $len = $images[$i].Length
    $b = if ($s -ge 256) { 0 } else { $s }
    $w.Write([byte]$b); $w.Write([byte]$b); $w.Write([byte]0); $w.Write([byte]0)
    $w.Write([uint16]1); $w.Write([uint16]32); $w.Write([uint32]$len); $w.Write([uint32]$offset)
    $offset += $len
}
foreach ($img in $images) { $w.Write($img) }
$w.Close()
"Ikon dibuat: $((Resolve-Path $out).Path)"
