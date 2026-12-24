# Quantro Messenger — Native Obsidian Windows Setup Wizard (.exe) Builder
# 1. Renders high-DPI anti-aliased Swiss Geometric Q logo into windows/quantro.ico (256x256 PNG-ICO)
# 2. Compiles windows/QuantroMessenger.cs with embedded icon & assembly metadata via csc.exe
$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent $PSScriptRoot
$Version = '26.6.0'
$CscPath = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $CscPath)) {
  throw "C# compiler not found at $CscPath"
}

Add-Type -AssemblyName System.Drawing

$IcoPath = Join-Path $Root 'windows\quantro.ico'
$PngOut = Join-Path $Root 'windows\quantro-256.png'

# Render premium Matte Obsidian Swiss Geometric Q monogram (256x256, AA)
$bmp = New-Object System.Drawing.Bitmap(256, 256)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
$g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
$g.Clear([System.Drawing.Color]::Transparent)

$rect = New-Object System.Drawing.RectangleF(10, 10, 236, 236)
$rad = 56
$d = $rad * 2
$sq = New-Object System.Drawing.Drawing2D.GraphicsPath
$sq.AddArc($rect.X, $rect.Y, $d, $d, 180, 90)
$sq.AddArc($rect.Right - $d, $rect.Y, $d, $d, 270, 90)
$sq.AddArc($rect.Right - $d, $rect.Bottom - $d, $d, $d, 0, 90)
$sq.AddArc($rect.X, $rect.Bottom - $d, $d, $d, 90, 90)
$sq.CloseFigure()

$bgBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
  $rect,
  [System.Drawing.Color]::FromArgb(255, 22, 26, 36),
  [System.Drawing.Color]::FromArgb(255, 9, 11, 16),
  45.0
)
$rimPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(46, 255, 255, 255), 2.5)
$g.FillPath($bgBrush, $sq)
$g.DrawPath($rimPen, $sq)

# Geometric Q Ring
$ringPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 248, 250, 252), 26.0)
$g.DrawEllipse($ringPen, 72.0, 72.0, 112.0, 112.0)

# Architectural 45-degree notch & diagonal tail
$cutPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 9, 11, 16), 28.0)
$g.DrawLine($cutPen, 142.0, 142.0, 190.0, 190.0)

$tailPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 248, 250, 252), 24.0)
$tailPen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
$tailPen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
$g.DrawLine($tailPen, 146.0, 146.0, 188.0, 188.0)

$pngMs = New-Object System.IO.MemoryStream
$bmp.Save($pngMs, [System.Drawing.Imaging.ImageFormat]::Png)
$pngBytes = $pngMs.ToArray()
[System.IO.File]::WriteAllBytes($PngOut, $pngBytes)

$tailPen.Dispose(); $cutPen.Dispose(); $ringPen.Dispose(); $rimPen.Dispose(); $bgBrush.Dispose(); $sq.Dispose(); $g.Dispose(); $bmp.Dispose(); $pngMs.Dispose()

# Wrap 256x256 PNG into valid Windows .ico container
$ms = New-Object System.IO.MemoryStream
$bw = New-Object System.IO.BinaryWriter($ms)
$bw.Write([UInt16]0)
$bw.Write([UInt16]1)
$bw.Write([UInt16]1)
$bw.Write([Byte]0)
$bw.Write([Byte]0)
$bw.Write([Byte]0)
$bw.Write([Byte]0)
$bw.Write([UInt16]1)
$bw.Write([UInt16]32)
$bw.Write([UInt32]$pngBytes.Length)
$bw.Write([UInt32]22)
$bw.Write($pngBytes)
$bw.Flush()
[System.IO.File]::WriteAllBytes($IcoPath, $ms.ToArray())
$bw.Dispose(); $ms.Dispose()

$OutVersioned = Join-Path $Root "downloads\quantro-messenger-v$Version.exe"
$OutLatest = Join-Path $Root 'downloads\quantro-messenger-latest.exe'
$TanitimLatest = Join-Path $Root 'tanitim\downloads\quantro-messenger-latest.exe'
$SrcCs = Join-Path $Root 'windows\QuantroMessenger.cs'

& $CscPath /nologo /target:winexe /platform:anycpu /optimize+ `
  "/win32icon:$IcoPath" `
  "/out:$OutVersioned" `
  /r:System.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll `
  $SrcCs

if ($LASTEXITCODE -ne 0 -or -not (Test-Path $OutVersioned)) {
  throw "Failed to compile $OutVersioned"
}

Copy-Item $OutVersioned $OutLatest -Force
Copy-Item $OutVersioned $TanitimLatest -Force

$sha = (Get-FileHash -Path $OutVersioned -Algorithm SHA256).Hash.ToLowerInvariant()
$size = (Get-Item $OutVersioned).Length
$sumsContent = "$sha  quantro-messenger-v$Version.exe`n$sha  quantro-messenger-latest.exe`n"

[System.IO.File]::WriteAllText((Join-Path $Root 'downloads\WINDOWS-SHA256SUMS.txt'), $sumsContent, [System.Text.UTF8Encoding]::new($false))
[System.IO.File]::WriteAllText((Join-Path $Root 'tanitim\downloads\WINDOWS-SHA256SUMS.txt'), $sumsContent, [System.Text.UTF8Encoding]::new($false))

Write-Output "BUILT: $OutVersioned"
Write-Output "SIZE_BYTES: $size"
Write-Output "SHA256: $sha"
