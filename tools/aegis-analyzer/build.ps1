$ErrorActionPreference = 'Stop'
$aegisHome = $PSScriptRoot
$aegisLib = Join-Path $aegisHome '..\sentinel-analyzer\lib\*'
New-Item -ItemType Directory -Path (Join-Path $aegisHome 'out') -Force | Out-Null
& javac --release 17 -cp $aegisLib -d (Join-Path $aegisHome 'out') (Join-Path $aegisHome 'src\bastion\aegis\Main.java')
if ($LASTEXITCODE -ne 0) { throw 'Aegis compilation failed' }
& jar --create --file (Join-Path $aegisHome 'aegis-analyzer.jar') -C (Join-Path $aegisHome 'out') .
if ($LASTEXITCODE -ne 0) { throw 'Aegis packaging failed' }
