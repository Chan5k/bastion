$ErrorActionPreference = 'Stop'
$aegisRoot = Split-Path -Parent $PSScriptRoot
$aegisInput = Join-Path $aegisRoot 'artifacts\aegis-isolation\input'
New-Item -ItemType Directory -Path $aegisInput -Force | Out-Null
Compress-Archive -LiteralPath (Join-Path $aegisRoot 'fixtures\aegis\sql-vulnerable.java') -DestinationPath (Join-Path $aegisInput 'source.zip') -Force
& docker build -f (Join-Path $aegisRoot 'infrastructure\docker\aegis.Dockerfile') -t bastion-aegis-research:local $aegisRoot
if ($LASTEXITCODE -ne 0) { throw 'Aegis image build failed' }
foreach ($aegisTenant in @('tenant-a','tenant-b')) {
  $aegisResults = Join-Path $aegisRoot ('artifacts\aegis-isolation\' + $aegisTenant)
  New-Item -ItemType Directory -Path $aegisResults -Force | Out-Null
  & docker run --rm --network none --read-only --user 1000:1000 --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 96 --cpus 2 --memory 1536m --tmpfs /tmp:size=512m,mode=1777 --mount "type=bind,src=$aegisInput,dst=/input,readonly" --mount "type=bind,src=$aegisResults,dst=/results" --entrypoint node bastion-aegis-research:local tools/aegis-container-check.mjs
  if ($LASTEXITCODE -ne 0) { throw 'Aegis isolation assertions failed' }
}
