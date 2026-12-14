#!/usr/bin/env bash
set -euo pipefail
sentinel_root="$(cd "$(dirname "$0")/../.." && pwd)"
sentinel_lib="$sentinel_root/tools/sentinel-analyzer/lib"
mkdir -p "$sentinel_lib"
for artifact in asm asm-tree asm-analysis asm-util; do
  curl --fail --retry 3 --max-time 60 -sSL "https://repo.maven.apache.org/maven2/org/ow2/asm/$artifact/9.9/$artifact-9.9.jar" -o "$sentinel_lib/$artifact.jar"
done
SENTINEL_ASM_HOME="$sentinel_lib" sh "$sentinel_root/tools/sentinel-analyzer/build.sh"
