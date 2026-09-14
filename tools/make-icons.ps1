Add-Type -AssemblyName System.Drawing
function Make-Icon([int]$size, [string]$out) {
  $bmp = New-Object System.Drawing.Bitmap($size, $size)
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.SmoothingMode = 'AntiAlias'
  $g.TextRenderingHint = 'AntiAliasGridFit'
  $bg = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
        (New-Object System.Drawing.Point(0,0)), (New-Object System.Drawing.Point($size,$size)),
        [System.Drawing.Color]::FromArgb(255,13,20,38), [System.Drawing.Color]::FromArgb(255,24,42,72))
  $g.FillRectangle($bg, 0, 0, $size, $size)
  $pen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255,74,222,128), [Math]::Max(2, $size/32))
  $g.DrawRectangle($pen, [int]($size*0.06), [int]($size*0.06), [int]($size*0.88), [int]($size*0.88))
  $font = New-Object System.Drawing.Font('Consolas', ($size * 0.42), [System.Drawing.FontStyle]::Bold)
  $green = [System.Drawing.Brushes]::LimeGreen
  $sf = New-Object System.Drawing.StringFormat
  $sf.Alignment = 'Center'; $sf.LineAlignment = 'Center'
  $rect = New-Object System.Drawing.RectangleF(0, ($size * -0.02), $size, $size)
  $g.DrawString('{ }', $font, $green, $rect, $sf)
  $bmp.Save($out, [System.Drawing.Imaging.ImageFormat]::Png)
  $g.Dispose(); $bmp.Dispose()
}
Make-Icon 16  'extension\icons\icon16.png'
Make-Icon 48  'extension\icons\icon48.png'
Make-Icon 128 'extension\icons\icon128.png'
Write-Host 'icons done'
