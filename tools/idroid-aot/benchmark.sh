#!/usr/bin/env bash
# Run on the development host only. The panel must already be on the home screen.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=${1:?pass an empty output directory}
hz=${2:-60}
mkdir -p "$out"
out=$(realpath "$out")
if [[ -n $(ls -A "$out") ]]; then echo 'Output directory contains data' >&2; exit 1; fi
cc -O2 -Wall tools/sample_1000hz.c -o "$out/sample_1000hz"
export IDROID_SAMPLER="$out/sample_1000hz"
for i in warmup 1 2 3; do
    taskset -c 16-23 python3 tools/profile_e2e.py --touch-hz "$hz" > "$out/$i.txt"
done
IDROID_FRAME_TRACE="$out/drag.frames" taskset -c 16-23 python3 tools/profile_e2e.py --touch-hz "$hz" > "$out/profiled.txt" &
driver=$!
sleep 2.10
IDROID_SAMPLE_TRACE="$out/drag.meta" IDROID_HOT_FUNCTIONS="$out/drag.hot" \
    taskset -c 24-31 python3 tools/profile_1000hz.py SpringBoard 3600 > "$out/drag.prof" 2>&1
wait "$driver"
taskset -c 24-31 python3 tools/profile_stalls.py "$out/drag" > "$out/drag.stalls"
