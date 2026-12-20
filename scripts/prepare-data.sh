#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Makes what the restore process leaves on a device and the firmware image does not carry:
# the Data volume's directories, the disk, the persona manifest, a finished Setup
# Assistant, no lock screen, the daemons of missing hardware off. That is `fwprep data`
# (tools/fwprep/data.go, which says why each is there; the app's own install runs the same
# code), run here on the device as the owner of the root. It keeps what a boot has made
# since, and runs before every boot from a computer (run.sh, boot.sh, demo.sh).
# IDROID_LOCKSCREEN=1 leaves the phone's lock screen.
# With IDROID_TARGET=local it is this machine's fwprep (build/host), on this machine's root.
set -e
cd "$(dirname "$0")/.."
. scripts/device.sh
island_arg=""
case "${IDROID_ISLAND_FILL:-}" in
  1|yes) island_arg="-island-fill yes" ;;
  keep)  island_arg="-island-fill keep" ;;
  no)    island_arg="-island-fill no" ;;
esac
if [ "${IDROID_TARGET:-shell}" = local ]; then
  # Run directly, not through dsh: the directory's path may have spaces.
  scripts/build-fwprep.sh host
  mkdir -p "$DEV"
  dput build/host/fwprep "$DEV/fwprep"
  exec "$DEV/fwprep" data -root "$D/root" -ikernel "$IK" ${IDROID_LOCKSCREEN:+-lockscreen} $island_arg
fi
scripts/build-fwprep.sh android
dsh "mkdir -p $DEV"
dput build/android/fwprep $DEV/fwprep
dsh "$DEV/fwprep data -root $D/root -ikernel $IK ${IDROID_LOCKSCREEN:+-lockscreen} $island_arg"
