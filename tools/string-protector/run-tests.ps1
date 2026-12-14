# Compiles and runs the Bastion string-protector regression suites against the
# built string-protector.jar. Requires a JDK (>= 21 recommended). Exit 1 on any failure.
$ErrorActionPreference = 'Stop'
$sp = $PSScriptRoot
Push-Location $sp
try {
  $javac = if ($env:JAVAC) { $env:JAVAC } else { 'javac' }
  $java  = if ($env:JAVA)  { $env:JAVA }  else { 'java' }
  $libs = 'lib/asm-analysis.jar;lib/asm-commons.jar;lib/asm-tree.jar;lib/asm-util.jar;lib/asm.jar'
  $jar = 'string-protector.jar'
  $out = 'testout'
  Remove-Item -Recurse -Force $out -ErrorAction SilentlyContinue
  New-Item -ItemType Directory -Force -Path $out | Out-Null
  $sources = Get-ChildItem -Path 'test' -Recurse -Filter '*Test.java' | ForEach-Object { $_.FullName }
  & $javac --release 17 -cp "$jar;$libs" -d $out @sources
  $rc = 0
  foreach ($t in @(
      'dev.bastion.verify.InvocationReferenceReproTest',
      'dev.bastion.frames.FramesTest',
      'dev.bastion.cf.ControlFlowTest',
      'dev.bastion.nativegen.DriverGeneratorTest',
      'dev.bastion.flow.FlowObfuscationTest',
      'dev.bastion.partition.RegionSafetyTest',
      'dev.bastion.outline.OutliningTest',
      'dev.bastion.gen3.SeedThreadTest',
      'dev.bastion.ssa.SsaAnalysisTest',
      'dev.bastion.lifecycle.LifecycleGuardTest',
      'dev.bastion.opaque.OpaquePredicatesTest',
      'dev.bastion.mark.WatermarkTest',
      'bastion.BastionEnvTest',
      'bastion.BastionLicensingHardeningTest',
      'bastion.BastionLicensingHardeningTest',
      'dev.bastion.indy.IndirectionTest',
      'dev.bastion.strings.StringIndyTest',
      'dev.bastion.seal.KeySealTest')) {
    Write-Host "=== $t ==="
    & $java -cp "$out;$jar;$libs" $t
    if ($LASTEXITCODE -ne 0) { $rc = 1 }
  }
  Remove-Item -Recurse -Force $out -ErrorAction SilentlyContinue
  exit $rc
} finally { Pop-Location }
