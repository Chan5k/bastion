$ErrorActionPreference = 'Stop'
$toolDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Resolve-Path (Join-Path $toolDir '..\..')
$asm = Join-Path $root 'tools\string-protector\lib\asm.jar'
$asmCommons = Join-Path $root 'tools\string-protector\lib\asm-commons.jar'
$out = Join-Path $toolDir 'out'
New-Item -ItemType Directory -Force -Path $out | Out-Null
& javac --release 8 -d $out (Join-Path $toolDir 'src\dev\bastion\loader\LoaderAgent.java') (Join-Path $toolDir 'src\dev\bastion\loader\AttachHelper.java') (Join-Path $toolDir 'src\dev\bastion\loader\SelfAttach.java')
if ($LASTEXITCODE -ne 0) { throw 'whole-jar loader compilation failed' }
& javac --release 17 -cp "$asm;$asmCommons" -d $out (Join-Path $toolDir 'src\dev\bastion\loader\Pack.java')
if ($LASTEXITCODE -ne 0) { throw 'whole-jar packer compilation failed' }
& jar cfm (Join-Path $toolDir 'wholejar-loader.jar') (Join-Path $toolDir 'manifest.mf') -C $out 'dev/bastion/loader'
if ($LASTEXITCODE -ne 0) { throw 'whole-jar loader packaging failed' }
