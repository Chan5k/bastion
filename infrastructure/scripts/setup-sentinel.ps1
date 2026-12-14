$ErrorActionPreference='Stop'
$sentinelRoot=Split-Path (Split-Path $PSScriptRoot)
$sentinelLib=Join-Path $sentinelRoot 'tools/sentinel-analyzer/lib'
New-Item -ItemType Directory -Path $sentinelLib -Force | Out-Null
foreach($sentinelArtifact in @('asm','asm-tree','asm-analysis','asm-util')){
  Invoke-WebRequest -Uri "https://repo.maven.apache.org/maven2/org/ow2/asm/$sentinelArtifact/9.9/$sentinelArtifact-9.9.jar" -OutFile (Join-Path $sentinelLib "$sentinelArtifact.jar")
}
$env:SENTINEL_ASM_HOME=$sentinelLib
& (Join-Path $sentinelRoot 'tools/sentinel-analyzer/build.ps1')
