#!/usr/bin/env bash
# Builds the ASM-based string-protection tool: downloads ASM, compiles the
# transformer + decryptor, and packages string-protector.jar.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SP="$ROOT/tools/string-protector"
ASM=9.9
mkdir -p "$SP/lib" "$SP/out"
for a in asm asm-tree asm-analysis asm-commons asm-util; do
  curl -sSL -o "$SP/lib/$a.jar" "https://repo1.maven.org/maven2/org/ow2/asm/$a/$ASM/$a-$ASM.jar"
done
CP="$SP/lib/asm.jar:$SP/lib/asm-tree.jar:$SP/lib/asm-analysis.jar:$SP/lib/asm-commons.jar:$SP/lib/asm-util.jar"
# Compile ALL transform/runtime/verify sources. --release 17 pins classfile v61,
# required by the Paper/worker/ASM runtime (do not raise without re-validating).
rm -rf "$SP/out" && mkdir -p "$SP/out"
find "$SP/src" -name '*.java' > "$SP/.sources.txt"
javac --release 17 -cp "$CP" -d "$SP/out" @"$SP/.sources.txt"
rm -f "$SP/.sources.txt"
( cd "$SP" && jar cfe string-protector.jar dev.bastion.strings.Main -C out . )
echo ""
echo "Built $SP/string-protector.jar"
echo "Set in .env:  STRING_PROTECTOR_HOME=$SP"
