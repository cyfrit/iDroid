#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

set -eu
cd "$(dirname "$0")/.."
O=build/guest-dns
mkdir -p "$O"
# Keep the packageable outputs intact until both daemons have their entitlements.
T=$(mktemp -d "$O/.build.XXXXXX")
trap 'rm -rf "$T"' EXIT
xcrun -sdk iphoneos clang -arch arm64e -miphoneos-version-min=27.0 -O1 -Wall -fblocks \
  -framework CoreFoundation -framework SystemConfiguration \
  guest/dns/idroid-dns.c -o "$T/idroid-dns"
# Its entitlement lets it publish en0's service to configd as mobile (guest/dns/idroid-dns.c).
codesign -f -s - --entitlements guest/dns/idroid-dns.entitlements "$T/idroid-dns"

xcrun -sdk macosx clang -arch arm64e -mmacosx-version-min=27.0 -O1 -Wall -fblocks \
  -framework CoreFoundation -framework SystemConfiguration \
  guest/dns/idroid-dns.c -o "$T/idroid-dns-mac"
codesign -f -s - --entitlements guest/dns/idroid-dns.entitlements "$T/idroid-dns-mac"

mv -f "$T/idroid-dns" "$O/idroid-dns"
mv -f "$T/idroid-dns-mac" "$O/idroid-dns-mac"
