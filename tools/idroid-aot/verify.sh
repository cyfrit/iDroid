#!/usr/bin/env bash
# Rebuild the translator and check an image without touching a running instance.
set -euo pipefail
image=$(realpath "${1:?pass the iOS 27.2.1 AOT binary to check}")
cd "$(dirname "$0")/../.."
export PATH="$HOME/.local/bin:$PATH"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
tools/idroid-aot/build.sh
tools/idroid-aot/test-neon.sh "$tmp/neon"
"$tmp/neon"
"${CXX:-c++}" -std=c++17 -O2 tools/idroid-aot/hle_test.cpp -o "$tmp/check"
"$tmp/check" "$image"
tools/idroid-aot/idroid-aot --jobs 24 --no-hle --dylib QuartzCore --dylib libate.dylib --out "$tmp/vec.aot"
cd cpu
zig build test -Doptimize=ReleaseFast --summary all
for input in "$image" "$tmp/vec.aot"; do
    IDROID_AOT_IMAGE="$input" zig build test-aot -Doptimize=ReleaseFast --summary all
done
