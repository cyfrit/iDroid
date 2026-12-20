#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Development boot: runs iOS from /data/local/tmp/idroid as adb's shell user (no app
# involved; any ikernel option can be given), where logs and files are easy to reach.
#   scripts/boot.sh [ikernel options]    # e.g. --log trap,missing --only SpringBoard
#   scripts/boot.sh stop
# The screen is the panel link: tools/panel.py after `adb forward tcp:27042 tcp:27042`;
# the speaker is the audio link on the next port (`tools/panel.py listen`).
# Stops the system running in the app, if any (they would share the panel link's port).
# Log: /data/local/tmp/idroid/boot.log.
set -e
cd "$(dirname "$0")/.."
IDROID_TARGET=shell
export IDROID_TARGET
. scripts/device.sh
dkill
[ "$1" = stop ] && exit 0
adb push -q build/android/ikernel $D/ikernel >/dev/null
scripts/build-fwprep.sh host
rm -rf build/registry  # the registry, its version and the device tree, as the app keeps them
build/host/fwprep registry -root build/registry work/fw/dt/d27ap.dtree
R=build/registry/System/Library/Caches/idroid
for f in registry.bin registry.version DeviceTree; do adb push -q "$R/$f" "$D/root/System/Library/Caches/idroid/$f" >/dev/null; done
scripts/install-dns.sh
resolve_island_fill "$@"
island_fill="$IDROID_ISLAND_FILL"
[ -n "$IDROID_ISLAND_SCRATCH" ] && island_fill=keep
IDROID_ISLAND_FILL="$island_fill" scripts/prepare-data.sh >/dev/null
scripts/install-audio.sh
scripts/install-installer.sh
adb forward tcp:27042 tcp:27042 >/dev/null
adb forward tcp:27043 tcp:27043 >/dev/null
adb shell "cd $D && (setsid ./ikernel --root root $* /sbin/launchd > boot.log 2>&1 < /dev/null &)"
echo "iOS is booting on the device (shell user). tools/panel.py shows and drives its screen."
