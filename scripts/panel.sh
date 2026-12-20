#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later

# tools/panel.py against the device ANDROID_SERIAL names, using a separate local port
# for a second device. The app serves TCP with `--panel-port 27042` in files/ikernel.args.
#   scripts/panel.sh shot out.png | tap X Y | swipe X0 Y0 X1 Y1 SECONDS | listen out.wav [seconds] ...
#   PANEL_PORT  the local panel port (27142); listen uses the next port
HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PANEL_PORT:-27142}
offset=0
if [[ ${1:-} == listen && $# -ge 2 ]]; then offset=1; fi
if [[ ! $PORT =~ ^[0-9]{1,5}$ ]] || (( 10#$PORT < 1 || 10#$PORT + offset > 65535 )); then
    echo "Invalid PANEL_PORT for this command: $PORT" >&2
    exit 1
fi
adb forward "tcp:$((10#$PORT + offset))" "tcp:$((27042 + offset))" >/dev/null || exit
IDROID_PANEL_PORT=$PORT exec python3 "$HERE/../tools/panel.py" "$@"
