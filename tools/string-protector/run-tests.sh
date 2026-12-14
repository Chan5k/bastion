#!/usr/bin/env bash
# Compiles and runs the Bastion string-protector regression suites against the
# built string-protector.jar. Requires a JDK (>= 21 recommended, to exercise the
# real interface-method linkage rules). Exits non-zero if any suite fails.
set -euo pipefail
SP="$(cd "$(dirname "$0")" && pwd)"
JAVA="${JAVA:-java}"
JAVAC="${JAVAC:-javac}"
SEP=':'
case "$(uname -s 2>/dev/null || echo)" in
  MINGW*|MSYS*|CYGWIN*|Windows_NT) SEP=';' ;;
esac
cd "$SP"
# Relative paths (cwd = $SP) so both native and MSYS javac/java accept them.
LIBS="lib/asm-analysis.jar${SEP}lib/asm-commons.jar${SEP}lib/asm-tree.jar${SEP}lib/asm-util.jar${SEP}lib/asm.jar"
JAR="string-protector.jar"
OUT="testout"
rm -rf "$OUT" && mkdir -p "$OUT"
# Only the regression suites (skip standalone generators like MakeInterfaceResourceJar).
find test -name '*Test.java' > "$OUT/.t.txt"
"$JAVAC" --release 17 -cp "${JAR}${SEP}${LIBS}" -d "$OUT" @"$OUT/.t.txt"
rc=0
for T in \
  dev.bastion.verify.InvocationReferenceReproTest \
  dev.bastion.nativegen.DriverGeneratorTest \
  dev.bastion.flow.FlowObfuscationTest \
  dev.bastion.lifecycle.LifecycleGuardTest \
  dev.bastion.opaque.OpaquePredicatesTest \
  dev.bastion.mark.WatermarkTest \
  bastion.BastionEnvTest \
  dev.bastion.indy.IndirectionTest \
  dev.bastion.strings.StringIndyTest \
  dev.bastion.seal.KeySealTest; do
  echo "=== $T ==="
  "$JAVA" -cp "${OUT}${SEP}${JAR}${SEP}${LIBS}" "$T" || rc=1
done
rm -rf "$OUT"
exit $rc
