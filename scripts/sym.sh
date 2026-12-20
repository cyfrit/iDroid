#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Symbolizes guest addresses against the firmware's shared cache: scripts/sym.sh ADDR...
C="$(dirname "$0")/../work/fw/24B156-iPhone14,7/24B156__iPhone14,7/dyld_shared_cache_arm64e"
status=0
for a in "$@"; do
    if symbols=$(ipsw dyld a2s "$C" "$a"); then
        printf '%s ' "$a"
        printf '%s\n' "$symbols" | tail -n 1
    else
        status=1
    fi
done
exit "$status"
