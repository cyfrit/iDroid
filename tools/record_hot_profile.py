#!/usr/bin/env python3
"""
Continuous multi-process hot-function profiler for iDroid (AOT + JIT + DSC dylibs).

Usage:
  record_hot_profile.py start  [--dir DIR] [--interval-us 2000]
  record_hot_profile.py status [--dir DIR]
  record_hot_profile.py stop   [--dir DIR]
  record_hot_profile.py analyze [--dir DIR]
"""
import argparse
import bisect
import collections
import glob
import mmap
import os
import re
import signal
import struct
import subprocess
import sys
import time

AOT_FILE = "/home/gpu/idroid/data/idroid_aot_v1.bin"
BASELINE_HOT = "/home/gpu/idroid/repo/tools/idroid-aot/hot.txt"
IKERNEL_BIN = "/home/gpu/idroid/repo/build/x86_64/ikernel"
SAMPLER_BIN = "/home/gpu/idroid/repo/tools/multi_sampler"
CACHE_DIR = "/home/gpu/idroid/data/root/private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld"
DEFAULT_DIR = "/home/gpu/idroid/data/profile_session"

REC_FMT = "<QiiBBBB16sQQQ16Q8Q"
REC_SIZE = struct.calcsize(REC_FMT)


def detect_regs_offset():
    try:
        out = subprocess.check_output(
            ["objdump", "-d", IKERNEL_BIN], text=True, errors="ignore"
        )
        in_fn = False
        for line in out.splitlines():
            if "<idroid_cpu_regs>:" in line:
                in_fn = True
                continue
            if in_fn:
                m = re.search(r"lea\s+0x([0-9a-fA-F]+)\(%rdi\),%rax", line)
                if m:
                    return int(m.group(1), 16)
                if "ret" in line:
                    break
    except Exception:
        pass
    return 0x4BE50


def load_aot_reverse_map(path):
    """Returns (code_offset, sorted_code_offs, corresponding_guest_pcs, aot_pc_set)."""
    if not os.path.exists(path):
        return 0, [], [], set()
    with open(path, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        magic, ver, flags, u0, u1, rlo, rhi, fcnt, hsz, hoff, coff, cbytes = (
            struct.unpack_from("<QIIQQQQQQQQQ", mm, 0)
        )
        pairs = []
        for i in range(hsz):
            pc, off, sz = struct.unpack_from("<QII", mm, hoff + i * 16)
            if pc != 0:
                pairs.append((off, pc))
        mm.close()
    pairs.sort(key=lambda x: x[0])
    offs = [p[0] for p in pairs]
    pcs = [p[1] for p in pairs]
    return coff, offs, pcs, set(pcs)


class DscIndex:
    """Fast dyld_shared_cache dylib + function-start resolver."""

    def __init__(self, cache_dir):
        self.img_starts = []
        self.img_ends = []
        self.img_names = []
        self._load(cache_dir)

    def _load(self, cache_dir):
        main_path = os.path.join(cache_dir, "dyld_shared_cache_arm64e")
        if not os.path.exists(main_path):
            return
        with open(main_path, "rb") as f:
            hdr = f.read(0x200)
            mapping_off, mapping_cnt, img_old_off, img_old_cnt = struct.unpack_from(
                "<IIII", hdr, 0x10
            )
            img_off, img_cnt = struct.unpack_from("<II", hdr, 0x1C0)
            if img_cnt == 0:
                img_off, img_cnt = img_old_off, img_old_cnt
            f.seek(img_off)
            raw_imgs = f.read(img_cnt * 32)
            entries = []
            for i in range(img_cnt):
                addr, mtime, inode, path_off, pad = struct.unpack_from(
                    "<QQQII", raw_imgs, i * 32
                )
                f.seek(path_off)
                raw_name = f.read(256).split(b"\x00", 1)[0].decode("utf-8", "ignore")
                base = os.path.basename(raw_name)
                entries.append((addr, base, raw_name))
        entries.sort(key=lambda x: x[0])
        for i, (addr, base, full) in enumerate(entries):
            end = entries[i + 1][0] if i + 1 < len(entries) else addr + 0x200000
            self.img_starts.append(addr)
            self.img_ends.append(end)
            self.img_names.append(base)

    def dylib_of(self, pc):
        if 0x400000000 <= pc < 0x400290000:
            return "reims-graphics"
        if not self.img_starts:
            return None
        i = bisect.bisect_right(self.img_starts, pc) - 1
        if i >= 0 and pc < self.img_ends[i]:
            return self.img_names[i]
        return None


def load_baseline_hot(path):
    heat = collections.Counter()
    if os.path.exists(path):
        with open(path, "r") as f:
            for line in f:
                parts = line.split()
                if len(parts) == 2:
                    try:
                        heat[int(parts[0], 16)] += int(parts[1])
                    except ValueError:
                        pass
    return heat


def analyze_session(sess_dir):
    raw_path = os.path.join(sess_dir, "raw_samples.bin")
    if not os.path.exists(raw_path):
        print("No raw_samples.bin yet.")
        return

    coff, aot_offs, aot_pcs, aot_pc_set = load_aot_reverse_map(AOT_FILE)
    dsc = DscIndex(CACHE_DIR)
    baseline = load_baseline_hot(BASELINE_HOT)

    def resolve_aot(off):
        if off < coff:
            return 0
        rel = off - coff
        j = bisect.bisect_right(aot_offs, rel) - 1
        return aot_pcs[j] if j >= 0 else 0

    data = open(raw_path, "rb").read()
    n_rec = len(data) // REC_SIZE

    kind_cnt = collections.Counter()
    comm_cnt = collections.Counter()
    aot_heat = collections.Counter()
    jit_dylib_cnt = collections.Counter()
    aot_dylib_cnt = collections.Counter()
    jit_pc_cnt = collections.Counter()
    first_ts = None
    last_ts = None

    for idx in range(n_rec):
        unpacked = struct.unpack_from(REC_FMT, data, idx * REC_SIZE)
        ts_ns, pid, tid, kind, n_aot, n_arm, _pad, comm_b, rip_off, gpc, glr = unpacked[:11]
        aot_callers = unpacked[11:27]
        arm_callers = unpacked[27:35]
        if first_ts is None:
            first_ts = ts_ns
        last_ts = ts_ns
        comm = comm_b.split(b"\x00", 1)[0].decode("utf-8", "ignore")
        kind_cnt[kind] += 1
        comm_cnt[comm] += 1

        if kind == 1:  # AOT
            fn_pc = resolve_aot(rip_off)
            if fn_pc:
                aot_heat[fn_pc] += 2  # direct leaf hit
                d = dsc.dylib_of(fn_pc)
                if d:
                    aot_dylib_cnt[d] += 1
            seen = {fn_pc} if fn_pc else set()
            for c_off in aot_callers[:n_aot]:
                cpc = resolve_aot(c_off)
                if cpc and cpc not in seen:
                    seen.add(cpc)
                    aot_heat[cpc] += 1
        elif kind == 2:  # JIT
            seen_aot = set()
            for c_off in aot_callers[:n_aot]:
                cpc = resolve_aot(c_off)
                if cpc and cpc not in seen_aot:
                    seen_aot.add(cpc)
                    aot_heat[cpc] += 1
            for addr in (gpc, glr, *arm_callers[:n_arm]):
                if not addr:
                    continue
                if addr in aot_pc_set:
                    aot_heat[addr] += 1
                else:
                    d = dsc.dylib_of(addr)
                    if d:
                        jit_dylib_cnt[d] += 1
                    jit_pc_cnt[addr] += 1

    dur_s = ((last_ts - first_ts) / 1e9) if (first_ts and last_ts and last_ts > first_ts) else 0.0
    total = max(1, n_rec)

    # Write newly recorded hot PCs
    rec_hot_path = os.path.join(sess_dir, "hot_recorded.txt")
    with open(rec_hot_path, "w") as f:
        for pc, cnt in aot_heat.most_common():
            f.write(f"{pc:x} {cnt}\n")

    # Write merged hot.txt (baseline + recorded)
    merged = collections.Counter(baseline)
    merged.update(aot_heat)
    merged_path = os.path.join(sess_dir, "hot_merged.txt")
    with open(merged_path, "w") as f:
        for pc, cnt in merged.most_common():
            f.write(f"{pc:x} {cnt}\n")

    new_only = set(aot_heat.keys()) - set(baseline.keys())

    # Write missing non-AOT dylibs
    # Determine which dylibs are already covered in AOT
    aot_covered_dylibs = set()
    for pc in aot_pc_set:
        d = dsc.dylib_of(pc)
        if d:
            aot_covered_dylibs.add(d)
    missing_dylibs = [
        (d, cnt) for d, cnt in jit_dylib_cnt.most_common() if d not in aot_covered_dylibs
    ]
    with open(os.path.join(sess_dir, "missing_dylibs.txt"), "w") as f:
        for d, cnt in missing_dylibs:
            f.write(f"{d} {cnt}\n")

    lines = [
        f"=== iDroid Live Profiler Status ({time.strftime('%H:%M:%S')}) ===",
        f"Duration       : {dur_s:.1f}s",
        f"Total samples  : {n_rec}  (AOT={kind_cnt[1]} [{100*kind_cnt[1]/total:.1f}%], JIT={kind_cnt[2]} [{100*kind_cnt[2]/total:.1f}%], ikernel={kind_cnt[3]} [{100*kind_cnt[3]/total:.1f}%], other={kind_cnt[4]} [{100*kind_cnt[4]/total:.1f}%])",
        f"AOT functions  : {len(aot_heat)} recorded ({len(new_only)} NEW beyond baseline {len(baseline)}, merged={len(merged)})",
        f"JIT raw PCs    : {len(jit_pc_cnt)} across {len(missing_dylibs)} non-AOT DSC dylibs",
        "",
        "--- Top Processes Sampled ---",
    ]
    for comm, cnt in comm_cnt.most_common(15):
        lines.append(f"  {comm:20s} : {cnt:6d} ({100*cnt/total:4.1f}%)")
    lines.append("")
    lines.append("--- Top AOT Dylibs Hit ---")
    aot_tot = max(1, sum(aot_dylib_cnt.values()))
    for d, cnt in aot_dylib_cnt.most_common(15):
        lines.append(f"  {d:32s} : {cnt:6d} ({100*cnt/aot_tot:4.1f}%)")
    lines.append("")
    lines.append("--- Top MISSING (Non-AOT) Dylibs Hitting JIT ---")
    for d, cnt in missing_dylibs[:20]:
        lines.append(f"  {d:32s} : {cnt:6d}")
    lines.append("")
    lines.append("--- Top ALL Dylibs Hitting JIT (incl. AOT-covered fallbacks) ---")
    for d, cnt in jit_dylib_cnt.most_common(15):
        tag = "[NEW]" if d not in aot_covered_dylibs else "[in-AOT]"
        lines.append(f"  {d:32s} : {cnt:6d} {tag}")

    summary = "\n".join(lines) + "\n"
    with open(os.path.join(sess_dir, "live_status.txt"), "w") as f:
        f.write(summary)
    return summary


def cmd_start(args):
    os.makedirs(args.dir, exist_ok=True)
    pid_file = os.path.join(args.dir, "sampler.pid")
    if os.path.exists(pid_file):
        try:
            old = int(open(pid_file).read().strip())
            os.kill(old, 0)
            print(f"Profiler already running (PID {old}) -> {args.dir}")
            return
        except Exception:
            pass
    raw_path = os.path.join(args.dir, "raw_samples.bin")
    if args.reset and os.path.exists(raw_path):
        os.remove(raw_path)
    regs_off = detect_regs_offset()
    log_path = os.path.join(args.dir, "sampler.log")
    cmd = [
        "taskset", "-c", args.cpus,
        SAMPLER_BIN, raw_path, AOT_FILE, hex(regs_off), str(args.interval_us),
    ]
    with open(log_path, "ab") as lf:
        proc = subprocess.Popen(
            cmd, stdout=lf, stderr=lf, stdin=subprocess.DEVNULL, start_new_session=True
        )
    with open(pid_file, "w") as pf:
        pf.write(str(proc.pid) + "\n")
    print(f"Started multi_sampler PID={proc.pid} on CPUs {args.cpus} (interval={args.interval_us}us, regs_off={hex(regs_off)}) -> {raw_path}")


def cmd_stop(args):
    pid_file = os.path.join(args.dir, "sampler.pid")
    if os.path.exists(pid_file):
        try:
            pid = int(open(pid_file).read().strip())
            os.kill(pid, signal.SIGTERM)
            for _ in range(20):
                try:
                    os.kill(pid, 0)
                    time.sleep(0.1)
                except ProcessLookupError:
                    break
            print(f"Stopped multi_sampler PID={pid}")
        except Exception as e:
            print(f"Stop note: {e}")
        os.remove(pid_file)
    summary = analyze_session(args.dir)
    if summary:
        print(summary)


def cmd_status(args):
    pid_file = os.path.join(args.dir, "sampler.pid")
    running = False
    pid = None
    if os.path.exists(pid_file):
        try:
            pid = int(open(pid_file).read().strip())
            os.kill(pid, 0)
            running = True
        except Exception:
            pass
    print(f"Recorder: {'RUNNING (PID ' + str(pid) + ')' if running else 'STOPPED'}")
    summary = analyze_session(args.dir)
    if summary:
        print(summary)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["start", "stop", "status", "analyze"])
    ap.add_argument("--dir", default=DEFAULT_DIR)
    ap.add_argument("--cpus", default="16-31")
    ap.add_argument("--interval-us", type=int, default=2000)
    ap.add_argument("--reset", action="store_true")
    args = ap.parse_args()
    if args.action == "start":
        cmd_start(args)
    elif args.action == "stop":
        cmd_stop(args)
    elif args.action == "status":
        cmd_status(args)
    else:
        s = analyze_session(args.dir)
        if s:
            print(s)


if __name__ == "__main__":
    main()
