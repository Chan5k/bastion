$ErrorActionPreference = 'Stop'
$sentinelHome = $PSScriptRoot
$sentinelLibraries = if($env:SENTINEL_ASM_HOME){Join-Path $env:SENTINEL_ASM_HOME '*'}else{Join-Path $sentinelHome 'lib\*'}
New-Item -ItemType Directory -Path (Join-Path $sentinelHome 'out') -Force | Out-Null
& javac --release 17 -cp $sentinelLibraries -d (Join-Path $sentinelHome 'out') (Join-Path $sentinelHome 'src\bastion\sentinel\Main.java')
if ($LASTEXITCODE -ne 0) { throw 'Sentinel Java compilation failed' }
& jar --create --file (Join-Path $sentinelHome 'sentinel-analyzer.jar') -C (Join-Path $sentinelHome 'out') .
if ($LASTEXITCODE -ne 0) { throw 'Sentinel JAR packaging failed' }
