#!/usr/bin/env python3
import struct
import sys

p = sys.argv[1]
d = bytearray(open(p, "rb").read())
pe = struct.unpack_from("<I", d, 0x3C)[0]
opt = pe + 24
# Clear IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA (0x0020) and DYNAMIC_BASE (0x0040)
# so Windows keeps host stacks/heaps below 4 GiB and loads ikernel.exe at 256 GiB.
dc = struct.unpack_from("<H", d, opt + 70)[0] & ~0x0060
struct.pack_into("<H", d, opt + 70, dc)
struct.pack_into("<I", d, opt + 64, 0)
open(p, "wb").write(d)
