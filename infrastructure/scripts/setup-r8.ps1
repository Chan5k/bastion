# Downloads R8 and a stub android.jar into tools/r8 and prints the .env values.
# Run from the repo root:  pwsh infrastructure/scripts/setup-r8.ps1
$ErrorActionPreference = 'Stop'
$R8Version = '8.5.35'
$root = (Resolve-Path "$PSScriptRoot/../..").Path
$dir = Join-Path $root 'tools/r8'
New-Item -ItemType Directory -Force -Path $dir | Out-Null

$r8 = Join-Path $dir 'r8.jar'
$android = Join-Path $dir 'android.jar'

Write-Host "Downloading R8 $R8Version ..."
Invoke-WebRequest "https://maven.google.com/com/android/tools/r8/$R8Version/r8-$R8Version.jar" -OutFile $r8
Write-Host "Downloading stub android.jar ..."
Invoke-WebRequest "https://repo1.maven.org/maven2/com/google/android/android/4.1.1.4/android-4.1.1.4.jar" -OutFile $android

Write-Host ""
Write-Host "Add these to your .env (the worker will run real R8):"
Write-Host "R8_JAR=$r8"
Write-Host "ANDROID_JAR=$android"
Write-Host "BUILD_MIN_API=24"
Write-Host ""
Write-Host "Verify: java -cp `"$r8`" com.android.tools.r8.R8 --version"
