#!/bin/sh
set -eu
cd "$(dirname "$0")"
mkdir -p out
javac --release 17 -cp '../sentinel-analyzer/lib/*' -d out src/bastion/aegis/Main.java
jar --create --file aegis-analyzer.jar -C out .
