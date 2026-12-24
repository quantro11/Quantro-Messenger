# Quantro Messenger — Native Zero-Bloat Windows Desktop (.exe) Builder
# Compiles windows/QuantroMessenger.cs with embedded Quantro icon via .NET csc.exe.
$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent $PSScriptRoot
$Version = '26.5.0'
$CscPath = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $CscPath)) {
  throw "C# compiler not found at $CscPath"
}

$PngPath = Join-Path $Root 'android\res\mipmap-xxxhdpi\ic_launcher.png'
$IcoPath = Join-Path $Root 'windows\quantro.ico'

# Build a valid single-entry PNG-backed Windows .ico (Vista/Win10/Win11 native format)
$pngBytes = [System.IO.File]::ReadAllBytes($PngPath)
$ms = New-Object System.IO.MemoryStream
$bw = New-Object System.IO.BinaryWriter($ms)
$bw.Write([UInt16]0)   # Reserved
$bw.Write([UInt16]1)   # Type: Icon
$bw.Write([UInt16]1)   # Image count: 1
$bw.Write([Byte]0)     # Width: 256 (0 means 256 in ICO)
$bw.Write([Byte]0)     # Height: 256
$bw.Write([Byte]0)     # Color palette
$bw.Write([Byte]0)     # Reserved
$bw.Write([UInt16]1)   # Color planes
$bw.Write([UInt16]32)  # Bits per pixel
$bw.Write([UInt32]$pngBytes.Length)
$bw.Write([UInt32]22)  # Offset (6-byte header + 16-byte dir entry)
$bw.Write($pngBytes)
$bw.Flush()
[System.IO.File]::WriteAllBytes($IcoPath, $ms.ToArray())
$bw.Dispose()
$ms.Dispose()

$OutVersioned = Join-Path $Root "downloads\quantro-messenger-v$Version.exe"
$OutLatest = Join-Path $Root 'downloads\quantro-messenger-latest.exe'
$TanitimLatest = Join-Path $Root 'tanitim\downloads\quantro-messenger-latest.exe'
$SrcCs = Join-Path $Root 'windows\QuantroMessenger.cs'

& $CscPath /nologo /target:winexe /platform:anycpu /optimize+ `
  "/win32icon:$IcoPath" `
  "/out:$OutVersioned" `
  /r:System.dll /r:System.Windows.Forms.dll `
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
