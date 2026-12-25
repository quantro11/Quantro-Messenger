# Quantro Messenger — Render Swiss Geometric Q Logo for All 5 Android Mipmap Densities
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$Root = Split-Path -Parent $PSScriptRoot
$Targets = @(
  @{ dir = 'mipmap-mdpi';    size = 48 },
  @{ dir = 'mipmap-hdpi';    size = 72 },
  @{ dir = 'mipmap-xhdpi';   size = 96 },
  @{ dir = 'mipmap-xxhdpi';  size = 144 },
  @{ dir = 'mipmap-xxxhdpi'; size = 192 }
)

foreach ($t in $Targets) {
  $sz = [int]$t.size
  $bmp = New-Object System.Drawing.Bitmap($sz, $sz)
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
  $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
  $g.Clear([System.Drawing.Color]::Transparent)

  $pad = $sz * 0.04
  $w = $sz - ($pad * 2)
  $rad = $sz * 0.22
  $d = $rad * 2
  $rect = New-Object System.Drawing.RectangleF($pad, $pad, $w, $w)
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
  $rimPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(46, 255, 255, 255), [float]([Math]::Max(1.0, $sz * 0.012)))
  $g.FillPath($bgBrush, $sq)
  $g.DrawPath($rimPen, $sq)

  $ringPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 248, 250, 252), [float]($sz * 0.102))
  $g.DrawEllipse($ringPen, [float]($sz * 0.281), [float]($sz * 0.281), [float]($sz * 0.438), [float]($sz * 0.438))

  $cutPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 9, 11, 16), [float]($sz * 0.11))
  $g.DrawLine($cutPen, [float]($sz * 0.555), [float]($sz * 0.555), [float]($sz * 0.742), [float]($sz * 0.742))

  $tailPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 248, 250, 252), [float]($sz * 0.094))
  $tailPen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
  $tailPen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
  $g.DrawLine($tailPen, [float]($sz * 0.57), [float]($sz * 0.57), [float]($sz * 0.734), [float]($sz * 0.734))

  $outPath = Join-Path $Root "android\res\$($t.dir)\ic_launcher.png"
  $bmp.Save($outPath, [System.Drawing.Imaging.ImageFormat]::Png)

  $tailPen.Dispose(); $cutPen.Dispose(); $ringPen.Dispose(); $rimPen.Dispose(); $bgBrush.Dispose(); $sq.Dispose(); $g.Dispose(); $bmp.Dispose()
  Write-Output "Rendered $outPath (${sz}x${sz})"
}
