# Builds the ASM-based string-protection tool on Windows.
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot/../..").Path
$sp = Join-Path $root 'tools/string-protector'
$asm = '9.9'
New-Item -ItemType Directory -Force -Path "$sp/lib","$sp/out" | Out-Null
foreach ($a in 'asm','asm-tree','asm-analysis','asm-commons','asm-util') {
  $dest = Join-Path $sp "lib/$a.jar"
  Invoke-WebRequest "https://repo1.maven.org/maven2/org/ow2/asm/$a/$asm/$a-$asm.jar" -OutFile $dest
}
$cp = "$sp/lib/asm.jar;$sp/lib/asm-tree.jar;$sp/lib/asm-analysis.jar;$sp/lib/asm-commons.jar;$sp/lib/asm-util.jar"
# --release 17: injected runtime helpers must load on Java 17+ Paper servers and
# the tool must load on the worker's Java 17 runtime (and stay within ASM's range).
# Compile ALL transform/runtime/verify sources, not just the string pass.
Remove-Item -Recurse -Force "$sp/out" -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path "$sp/out" | Out-Null
$sources = Get-ChildItem -Path "$sp/src" -Recurse -Filter *.java | ForEach-Object { $_.FullName }
& javac --release 17 -cp $cp -d "$sp/out" @sources
Push-Location $sp; & jar cfe string-protector.jar dev.bastion.strings.Main -C out .; Pop-Location
Write-Host ""
Write-Host "Built $sp/string-protector.jar"
Write-Host "Set in .env:  STRING_PROTECTOR_HOME=$sp"
