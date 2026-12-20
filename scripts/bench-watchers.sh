#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# From an arm64 Mac with adb and a guest SSH wrapper. Supply a local workload
# command, e.g. export SSH=...; scripts/bench-watchers.sh "$SSH" 'for i in {1..100}; do /usr/bin/true; done'
# The workload runs while eight unrelated guest processes watch SIGUSR1.
set -euo pipefail
: "${SSH:?set SSH to an executable guest SSH wrapper}"
(( $# )) || { echo "usage: $0 workload [args...]" >&2; exit 2; }
td=$(mktemp -d)
remote=
job=
cleanup() {
  if [[ -n $job ]]; then
    echo x >&3
    wait "$job" || true
  fi
  if [[ -n $remote ]]; then
    "$SSH" "rm -f $remote/kqidle && rmdir $remote" </dev/null || true
  fi
  rm -rf "$td"
}
trap cleanup EXIT
clang -arch arm64 -O2 -Wall -Werror "$(dirname "$0")/../tests/perf/kqidle.c" -o "$td/kqidle"
dir=$("$SSH" 'mktemp -d /tmp/kqidle.XXXXXXXX' </dev/null)
[[ $dir =~ ^/tmp/kqidle\.[a-zA-Z0-9]{8}$ ]] || exit 1
remote=$dir
"$SSH" "cat >$remote/kqidle && chmod +x $remote/kqidle" <"$td/kqidle"
mkfifo "$td/go"
exec 3<>"$td/go"
timeout 90 "$SSH" "$remote/kqidle" <"$td/go" >"$td/status" & job=$!
for i in {1..50}; do
  grep -qx ready "$td/status" && break
  sleep .2
done
grep -qx ready "$td/status" || { echo 'watchers did not start' >&2; exit 1; }
# Omit the parent. Count all threads in each blocked child, so we need no
# assumptions about the Linux names or order of ikernel's service threads.
pids=$(adb shell ps -A -o PID,PPID,COMM | awk '
  $3=="[kqidle]" || $3=="kqidle" { parent[$1]=$2 }
  END { for (i in parent) if (parent[i] in parent) print i }' | xargs)
[[ $pids =~ ^[0-9]+(\ [0-9]+){7}$ ]] || { echo "expected 8 observers: $pids" >&2; exit 1; }
snapshot() {
  adb shell "for p in $pids; do for f in /proc/\$p/task/*/schedstat; do
    read ns delay n <\$f || exit 1; echo \$ns \$n
  done; done" | awk 'NF != 2 {exit 1} {cpu+=$1; n+=$2} END {printf "%d %.0f %.0f\n",NR,cpu,n}'
}
report() {
  awk -v phase="$1" -v start="$2" -v finish="$3" 'BEGIN {
    split(start,a); split(finish,b)
    if (!a[1] || a[1]!=b[1] || b[2]<a[2] || b[3]<a[3]) exit 1
    printf "%s: %d threads, %.3f ms CPU, %d scheduling slices\n",phase,b[1],(b[2]-a[2])/1e6,b[3]-a[3]
  }'
}
sleep .5
a=$(snapshot)
sleep 2
b=$(snapshot)
report idle "$a" "$b"
"$@" </dev/null
c=$(snapshot)
report workload "$b" "$c"
echo x >&3
wait "$job"
job=
grep -x done "$td/status"
