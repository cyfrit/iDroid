# SPDX-License-Identifier: GPL-3.0-or-later

# /// script
# requires-python = ">=3.11"
# dependencies = ["numpy"]
# ///
"""Count instructions in a dyld shared cache's executable mappings that need CPU
features beyond Armv8.0, or that a native-execution host must rewrite.

Scans every executable mapping of every subcache file. Data inside executable
mappings (strings, constants) can match a mask by chance; with 20+ fixed bits that
is a few hundred words in a few GB, so counts are approximate in their last digits.

usage: uv run fw/isa_census.py CACHE_DIR
"""
import struct
import sys
from pathlib import Path

# name: (mask, value, what a native Armv8.0 host must do)
CLASSES = {
    "LSE ld<op>/swp":      (0x3F208C00, 0x38200000, "needs LSE (v8.1)"),
    "LSE cas":             (0x3FA07C00, 0x08A07C00, "needs LSE (v8.1)"),
    "LSE casp":            (0xBFA07C00, 0x08207C00, "needs LSE (v8.1)"),
    "ldapr":               (0x3FFFFC00, 0x38BFC000, "v8.3, 1:1 -> ldar"),
    "ldapur/stlur":        (0x3F200C00, 0x19000000, "v8.4"),
    "pac/aut/xpac (dp1)":  (0xFFFFC000, 0xDAC10000, "v8.3, 1:1 -> nop"),
    "pacga":               (0xFFE0FC00, 0x9AC03000, "v8.3, 1:1 -> eor"),
    "br/blr/ret *A*":      (0xFE9FF800, 0xD61F0800, "v8.3, 1:1 -> br/blr/ret"),
    "ldraa/ldrab":         (0xFF200400, 0xF8200400, "v8.3, ldr if offset fits"),
    "fjcvtzs":             (0xFFFFFC00, 0x1E7E0000, "v8.3, multi-instruction"),
    "fp16 scalar (approx)":(0xFF200000, 0x1EE00000, "v8.2 FP16"),
    "sdot/udot vector":    (0xBFA0FC00, 0x0E809400, "v8.2 DotProd"),
    "mrs tpidrro_el0":     (0xFFFFFFE0, 0xD53BD060, "1:1 rewrite (Linux keeps 0)"),
    "svc #0x80":           (0xFFFFFFFF, 0xD4001001, "trap (seccomp) or rewrite"),
    "hint pac (paciasp..)":(0xFFFFFD1F, 0xD503211F, "nop on v8.0: free"),
}
MRS_MASK, MRS_VAL = 0xFFF00000, 0xD5300000  # mrs Xt, S3_op1_Cn_Cm_op2


def mappings(path: Path):
    with path.open("rb") as f:
        hdr = f.read(0x200)
        if not hdr.startswith(b"dyld_v1"):
            return []
        off, count = struct.unpack_from("<II", hdr, 0x10)
        f.seek(off)
        out = []
        for _ in range(count):
            addr, size, foff, maxp, initp = struct.unpack("<QQQII", f.read(32))
            out.append((addr, size, foff, maxp, initp))
        return out


def main(cache_dir: str) -> None:
    files = sorted(p for p in Path(cache_dir).glob("dyld_shared_cache_arm64e*")
                   if p.suffix not in (".atlas", ".symbols", ".map"))
    if not files:
        sys.exit(f"error: no dyld_shared_cache_arm64e* files in {cache_dir}")
    import numpy as np  # here so that the checks above need no dependency
    totals = {k: 0 for k in CLASSES}
    sysregs: dict[int, int] = {}
    words_total = 0
    for p in files:
        for addr, size, foff, maxp, initp in mappings(p):
            if not (initp & 4):  # VM_PROT_EXECUTE
                continue
            words = np.fromfile(p, dtype="<u4", count=size // 4, offset=foff)
            words_total += words.size
            for name, (mask, val, _) in CLASSES.items():
                totals[name] += int(np.count_nonzero((words & mask) == val))
            mrs = words[(words & MRS_MASK) == MRS_VAL]
            regs, counts = np.unique(mrs & 0xFFFFFFE0, return_counts=True)
            for r, c in zip(regs.tolist(), counts.tolist()):
                sysregs[r] = sysregs.get(r, 0) + c
    print(f"executable words scanned: {words_total:,} ({words_total * 4 / 2**30:.2f} GiB)\n")
    print(f"{'class':24} {'count':>12}  host action")
    for name, (_, _, action) in CLASSES.items():
        print(f"{name:24} {totals[name]:>12,}  {action}")
    print("\nmrs system registers (op0=3), by count:")
    for r, c in sorted(sysregs.items(), key=lambda x: -x[1])[:25]:
        op1, crn, crm, op2 = (r >> 16) & 7, (r >> 12) & 15, (r >> 8) & 15, (r >> 5) & 7
        print(f"  S3_{op1}_C{crn}_C{crm}_{op2:<3} {c:>10,}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: fw/isa_census.py CACHE_DIR")
    main(sys.argv[1])
