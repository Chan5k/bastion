#!/bin/sh
set -eu
sentinel_home=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
mkdir -p "$sentinel_home/out"
javac --release 17 -cp "${SENTINEL_ASM_HOME:-$sentinel_home/lib}/*" -d "$sentinel_home/out" "$sentinel_home/src/bastion/sentinel/Main.java"
jar --create --file "$sentinel_home/sentinel-analyzer.jar" -C "$sentinel_home/out" .
