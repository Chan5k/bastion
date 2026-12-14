#!/usr/bin/env sh
set -eu
tool_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$tool_dir/../.." && pwd)
mkdir -p "$tool_dir/out"
javac --release 8 -d "$tool_dir/out" "$tool_dir/src/dev/bastion/loader/LoaderAgent.java" "$tool_dir/src/dev/bastion/loader/AttachHelper.java" "$tool_dir/src/dev/bastion/loader/SelfAttach.java"
javac --release 17 -cp "$root/tools/string-protector/lib/asm.jar:$root/tools/string-protector/lib/asm-commons.jar" -d "$tool_dir/out" "$tool_dir/src/dev/bastion/loader/Pack.java"
jar cfm "$tool_dir/wholejar-loader.jar" "$tool_dir/manifest.mf" -C "$tool_dir/out" 'dev/bastion/loader'
