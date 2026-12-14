#!/usr/bin/env bash
# Downloads R8 and a stub android.jar into tools/r8 and prints the .env values.
set -euo pipefail
R8_VERSION="8.5.35"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DIR="$ROOT/tools/r8"
mkdir -p "$DIR"
echo "Downloading R8 $R8_VERSION ..."
curl -sSL -o "$DIR/r8.jar" "https://maven.google.com/com/android/tools/r8/$R8_VERSION/r8-$R8_VERSION.jar"
echo "Downloading stub android.jar ..."
curl -sSL -o "$DIR/android.jar" "https://repo1.maven.org/maven2/com/google/android/android/4.1.1.4/android-4.1.1.4.jar"
cat <<MSG

Add these to your .env (the worker will run real R8):
R8_JAR=$DIR/r8.jar
ANDROID_JAR=$DIR/android.jar
BUILD_MIN_API=24

Verify: java -cp "$DIR/r8.jar" com.android.tools.r8.R8 --version
MSG
