#!/usr/bin/env python3
"""
idroid-aotd: Rosetta 2 (oahd) + ART style background LLVM-18 AOT compiler daemon.

Runs on idle host cores (e.g. CPUs 32-127, nice +10), zero contention with iOS (CPUs 0-15).
- Persists compiled per-dylib & per-App .aot modules in --cache-dir (instant reuse across reboots)
- Publishes compiled modules atomically to shared-memory registry.shm (wait-free hot-mount, zero restart!)
- Auto-compiles any uncompiled DSC dylib on first miss (kind=1)
- Auto-compiles any third-party App executable on launch (kind=2)
- Collects lightweight built-in hot-PC telemetry (kind=3) and auto-upgrades Tier-1 (-O1) modules
  to Tier-2 PGO (-O3 hot / -O2 warm / -Os cold) when idle!
"""
import argparse
import bisect
import collections
import hashlib
import json
import mmap
import os
import queue
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

REG_MAGIC = 0x31474552544F4149  # "IAOTREG1"
REG_VERSION = 1
MAX_MODS = 256
MOD_FMT = "<IIIIQQQQ64s192s"
MOD_SIZE = struct.calcsize(MOD_FMT)  # 304 bytes
HDR_FMT = "<QIIII"
HDR_SIZE = struct.calcsize(HDR_FMT)  # 24 bytes
REG_FILE_SIZE = 131072               # 128 KiB (> 24 + 256 * 304 = 77,848)

AOT_MAGIC = 0x314144494F524449       # "IDROIDA1"
AOT_VERSION = 2
FAST_DYLIBS = {
    "JavaScriptCore", "WebKit", "WebCore", "MobileSafariUI", "MobileSafari",
    "Network", "CFNetwork", "SpotlightIndex", "CoreServicesInternal",
    "libicucore.A.dylib", "libsqlite3.dylib", "CoreSVG", "libFontParser.dylib",
    "LinkMetadata", "LinkServices", "CoreAudio", "CoreVideo", "AVFoundation",
    "AudioToolbox", "MediaToolbox", "VideoToolbox", "Photos", "PhotosUI",
    "libsystem_eligibility.dylib", "libsystem_sandbox.dylib", "libsystem_info.dylib",
    "BiomeStorage", "CoreAnalytics", "RunningBoard", "TranslationUI", "Translation",
    "WebKitLegacy", "SafariShared", "SafariSharedUI", "SafariCore", "Preferences",
}

MSG_MAGIC = 0x414F5452               # "AOTR"


class DscIndex:
    def __init__(self, cache_dir):
        self.starts = []
        self.ends = []
        self.names = []
        self._load(cache_dir)

    def _load(self, cache_dir):
        main_path = os.path.join(cache_dir, "dyld_shared_cache_arm64e")
        if not os.path.exists(main_path):
            return
        with open(main_path, "rb") as f:
            hdr = f.read(0x200)
            _, _, img_old_off, img_old_cnt = struct.unpack_from("<IIII", hdr, 0x10)
            img_off, img_cnt = struct.unpack_from("<II", hdr, 0x1C0)
            if img_cnt == 0:
                img_off, img_cnt = img_old_off, img_old_cnt
            f.seek(img_off)
            raw = f.read(img_cnt * 32)
            entries = []
            for i in range(img_cnt):
                addr, _, _, path_off, _ = struct.unpack_from("<QQQII", raw, i * 32)
                f.seek(path_off)
                full = f.read(256).split(b"\x00", 1)[0].decode("utf-8", "ignore")
                entries.append((addr, os.path.basename(full)))
        entries.sort(key=lambda x: x[0])
        for i, (addr, name) in enumerate(entries):
            end = entries[i + 1][0] if i + 1 < len(entries) else addr + 0x200000
            self.starts.append(addr)
            self.ends.append(end)
            self.names.append(name)

    def dylib_of(self, pc):
        if not self.starts:
            return None
        i = bisect.bisect_right(self.starts, pc) - 1
        if i >= 0 and pc < self.ends[i]:
            return self.names[i]
        return None


def read_aot_header(path):
    try:
        with open(path, "rb") as f:
            raw = f.read(88)
        if len(raw) < 88:
            return None
        magic, ver, flags, u0, u1, ro_lo, ro_hi, fcnt, hsz, hoff, coff, cbytes = (
            struct.unpack("<QIIQQQQQQQQQ", raw)
        )
        if magic != AOT_MAGIC or ver != AOT_VERSION or fcnt == 0:
            return None
        return {
            "ro_lo": ro_lo,
            "ro_hi": ro_hi,
            "func_count": fcnt,
            "code_bytes": cbytes,
        }
    except Exception:
        return None


def load_base_covered_dylibs(base_aot_path, dsc):
    covered = set()
    if not os.path.exists(base_aot_path):
        return covered
    with open(base_aot_path, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        magic, ver, _, _, _, _, _, fcnt, hsz, hoff, _, _ = struct.unpack_from("<QIIQQQQQQQQQ", mm, 0)
        if magic == AOT_MAGIC and ver == AOT_VERSION:
            # Sample every slot; 820k slots takes ~0.5s in Python via iter_unpack
            for pc, _, _ in struct.iter_unpack("<QII", mm[hoff : hoff + hsz * 16]):
                if pc >= 0x180000000:
                    d = dsc.dylib_of(pc)
                    if d:
                        covered.add(d)
        mm.close()
    return covered


class AotDaemon:
    def __init__(self, args):
        self.args = args
        self.cache_dir = args.cache_dir
        self.dsc_dir = args.dsc_dir
        self.aot_bin = args.aot_bin
        self.base_aot = args.base_aot
        self.sock_path = args.sock
        self.reg_path = os.path.join(self.cache_dir, "registry.shm")
        self.manifest_path = os.path.join(self.cache_dir, "manifest.json")
        self.hot_path = os.path.join(self.cache_dir, "auto_hot.txt")
        self.stop_ev = threading.Event()

        os.makedirs(self.cache_dir, exist_ok=True)
        self.dsc = DscIndex(self.dsc_dir)
        self.base_dylibs = load_base_covered_dylibs(self.base_aot, self.dsc)
        self.log(f"indexed {len(self.dsc.names)} DSC dylibs; {len(self.base_dylibs)} already in base AOT")

        # Open/create registry.shm
        self.reg_fd = os.open(self.reg_path, os.O_RDWR | os.O_CREAT, 0o644)
        os.ftruncate(self.reg_fd, REG_FILE_SIZE)
        self.reg_mm = mmap.mmap(self.reg_fd, REG_FILE_SIZE, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
        self.reg_mm[:] = b"\x00" * REG_FILE_SIZE
        self.epoch = 0
        self.mod_count = 0
        self.lock = threading.Lock()
        self.key_to_slot = {}   # key ("dsc:WebKit" or "app:<hash>") -> slot idx
        self.manifest = {}      # key -> metadata dict
        self.pending = set()    # keys currently queued or compiling
        self.failed = set()     # keys that failed / had 0 funcs
        self.work_q = queue.PriorityQueue()
        self.hot_pcs = collections.Counter()
        self.mod_hot_hits = collections.Counter()  # key -> hot hits since Tier-1
        self.last_hot_flush = time.monotonic()

        self._write_header()
        self._load_hot_file()
        self._load_manifest()

    def log(self, msg):
        print(f"[aotd {time.strftime('%H:%M:%S')}] {msg}", flush=True)

    def _write_header(self):
        struct.pack_into(HDR_FMT, self.reg_mm, 0, REG_MAGIC, REG_VERSION, self.epoch, self.mod_count, 0)

    def _publish_slot(self, slot, state, gen, flags, tier, ro_lo, ro_hi, func_count, app_hash, name, path):
        off = HDR_SIZE + slot * MOD_SIZE
        nb = name.encode("utf-8", "ignore")[:63]
        pb = path.encode("utf-8", "ignore")[:191]
        # Write all metadata first with state=1 (or previous), then publish state + epoch
        struct.pack_into(
            MOD_FMT, self.reg_mm, off,
            state, gen, flags, tier, ro_lo, ro_hi, func_count, app_hash, nb, pb
        )
        if slot + 1 > self.mod_count:
            self.mod_count = slot + 1
        self.epoch += 1
        self._write_header()

    def _load_hot_file(self):
        if os.path.exists(self.hot_path):
            try:
                with open(self.hot_path, "r") as f:
                    for line in f:
                        parts = line.split()
                        if len(parts) == 2:
                            self.hot_pcs[int(parts[0], 16)] += int(parts[1])
                self.log(f"loaded {len(self.hot_pcs)} persisted auto-PGO hot PCs")
            except Exception as e:
                self.log(f"hot file load note: {e}")

    def _flush_hot_file(self):
        if not self.hot_pcs:
            return
        tmp = self.hot_path + ".tmp"
        try:
            with open(tmp, "w") as f:
                for pc, cnt in self.hot_pcs.most_common(50000):
                    f.write(f"{pc:x} {cnt}\n")
            os.replace(tmp, self.hot_path)
        except Exception:
            pass

    def _save_manifest(self):
        tmp = self.manifest_path + ".tmp"
        try:
            with open(tmp, "w") as f:
                json.dump(self.manifest, f, indent=2)
            os.replace(tmp, self.manifest_path)
        except Exception:
            pass

    def _load_manifest(self):
        if not os.path.exists(self.manifest_path):
            return
        try:
            saved = json.load(open(self.manifest_path, "r"))
        except Exception:
            return
        loaded = 0
        for key, meta in saved.items():
            path = meta.get("path", "")
            if not path or not os.path.exists(path):
                continue
            hdr = read_aot_header(path)
            if not hdr:
                continue
            if self.mod_count >= MAX_MODS:
                break
            slot = self.mod_count
            self.key_to_slot[key] = slot
            self.manifest[key] = meta
            self._publish_slot(
                slot, 2, meta.get("generation", 1), meta.get("flags", 0),
                meta.get("tier", 1), hdr["ro_lo"], hdr["ro_hi"], hdr["func_count"],
                meta.get("app_hash", 0), meta.get("name", key), path
            )
            loaded += 1
        if loaded:
            self.log(f"pre-mounted {loaded} cached .aot modules from disk (epoch={self.epoch})")

    def enqueue_dsc(self, dylib_name, weight=1, from_hot_poll=False):
        if not dylib_name or dylib_name in self.base_dylibs:
            return
        is_fast = dylib_name in FAST_DYLIBS
        # Non-curated DSC dylibs are ONLY considered from real CPU hot-poll samples (kind=3),
        # never from one-off cold miss notifications (kind=1). Prevents compiling 100+ MiB cold
        # background frameworks like GeoServices, AppleCV3D, ANECompiler, IntelligencePlatformCore.
        if not is_fast and not from_hot_poll:
            return
        key = f"dsc:{dylib_name}"
        with self.lock:
            if key in self.key_to_slot or key in self.pending or key in self.failed:
                return
            if self.mod_count >= MAX_MODS:
                return
            hits = self.mod_hot_hits[key] + weight
            self.mod_hot_hits[key] = hits
            if not is_fast and hits < 25:
                return
            self.pending.add(key)
        prio = 1 if is_fast else 2
        self.work_q.put((prio, -hits, time.monotonic(), key, {"kind": "dsc", "name": dylib_name, "tier": 1}))
        self.log(f"queued on-demand DSC dylib [p{prio} hits={hits}]: {dylib_name}")

    def enqueue_app(self, host_path, base_va, app_hash):
        if not host_path or not os.path.exists(host_path):
            return
        # Only compile user-installed Apps (excluding extensions/widgets) — skips cold system
        # daemons like identityservicesd (42 MiB) and widget extensions.
        is_user_app = (
            "/Bundle/Application/" in host_path
            and "/PlugIns/" not in host_path
            and ".appex/" not in host_path
        )
        if not is_user_app:
            return
        try:
            st = os.stat(host_path)
            if st.st_size < 131072:
                return
        except Exception:
            return
        name = os.path.basename(host_path)
        key = f"app:{app_hash:016x}"
        with self.lock:
            if key in self.key_to_slot or key in self.pending or key in self.failed:
                return
            if self.mod_count >= MAX_MODS:
                return
            self.pending.add(key)
        prio = 0 if is_user_app else 1
        self.work_q.put((
            prio, 0, time.monotonic(), key,
            {"kind": "app", "name": name, "host_path": host_path, "base_va": base_va, "app_hash": app_hash, "tier": 1}
        ))
        self.log(f"queued on-demand App binary [p{prio}]: {name} @ 0x{base_va:x} (hash=0x{app_hash:016x}, {st.st_size // 1024} KiB)")

    def maybe_enqueue_pgo_upgrade(self, key):
        with self.lock:
            if key in self.pending or key not in self.manifest:
                return
            meta = self.manifest[key]
            if meta.get("tier", 1) >= 2:
                return
            self.pending.add(key)
        job = dict(meta)
        job["tier"] = 2
        self.work_q.put((5, 0, time.monotonic(), key, job))
        self.log(f"queued background Tier-2 PGO (-O3/-O2/-Os) upgrade: {meta.get('name', key)}")

    def compile_one(self, key, job):
        tier = job.get("tier", 1)
        kind = job["kind"]
        name = job["name"]
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", name)[:40]
        if kind == "app":
            safe = f"app_{safe}_{job['app_hash']:08x}"
        gen = (self.manifest.get(key, {}).get("generation", 0)) + 1
        out_path = os.path.join(self.cache_dir, f"{safe}.v{gen}.aot")

        cmd = [
            "taskset", "-c", self.args.cpus,
            "ionice", "-c", "3",
            "nice", "-n", "15",
            self.aot_bin,
            "--cache-dir", self.dsc_dir,
            "--no-hle",
            "--tight-range",
            "--jobs", str(self.args.jobs),
            "--opt", "1" if tier == 1 else "2",
            "--out", out_path,
        ]
        if tier >= 2:
            self._flush_hot_file()
            if os.path.exists(self.hot_path):
                cmd += ["--profile", self.hot_path]
        if kind == "dsc":
            cmd += ["--dylib", name]
            flags = 0
            app_hash = 0
        else:
            cmd += ["--extra-macho", f"{job['host_path']}@0x{job['base_va']:x}"]
            flags = 1
            app_hash = job["app_hash"]

        t0 = time.monotonic()
        try:
            res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=300)
        except Exception as e:
            self.log(f"FAIL {key}: {e}")
            with self.lock:
                self.pending.discard(key)
                if tier == 1:
                    self.failed.add(key)
            return

        dt = time.monotonic() - t0
        hdr = read_aot_header(out_path) if res.returncode == 0 else None
        if not hdr:
            self.log(f"SKIP/FAIL {key} (rc={res.returncode}, {dt:.1f}s)")
            try:
                if os.path.exists(out_path):
                    os.remove(out_path)
            except Exception:
                pass
            with self.lock:
                self.pending.discard(key)
                if tier == 1:
                    self.failed.add(key)
            return

        fsize = os.path.getsize(out_path)
        with self.lock:
            slot = self.key_to_slot.get(key)
            if slot is None:
                if self.mod_count >= MAX_MODS:
                    self.pending.discard(key)
                    return
                slot = self.mod_count
                self.key_to_slot[key] = slot
            meta = {
                "kind": kind,
                "name": name,
                "path": out_path,
                "generation": gen,
                "flags": flags,
                "tier": tier,
                "ro_lo": hdr["ro_lo"],
                "ro_hi": hdr["ro_hi"],
                "func_count": hdr["func_count"],
                "app_hash": app_hash,
            }
            if kind == "app":
                meta["host_path"] = job["host_path"]
                meta["base_va"] = job["base_va"]
            self.manifest[key] = meta
            self._publish_slot(
                slot, 2, gen, flags, tier,
                hdr["ro_lo"], hdr["ro_hi"], hdr["func_count"], app_hash, name, out_path
            )
            self._save_manifest()
            self.pending.discard(key)

        self.log(
            f"PUBLISHED {name} [tier={tier} v{gen}] -> {hdr['func_count']} funcs, "
            f"{fsize / 1048576:.1f} MiB, [0x{hdr['ro_lo']:x}..0x{hdr['ro_hi']:x}) "
            f"in {dt:.1f}s (slot={slot}, epoch={self.epoch})"
        )

    def worker_loop(self):
        while not self.stop_ev.is_set():
            try:
                _, _, _, key, job = self.work_q.get(timeout=0.5)
            except queue.Empty:
                continue
            self.compile_one(key, job)

    def serve(self):
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        sock.bind(self.sock_path)
        os.chmod(self.sock_path, 0o666)
        sock.setblocking(False)
        self.log(f"listening on {self.sock_path} (registry={self.reg_path}, cpus={self.args.cpus}, jobs={self.args.jobs})")

        wt = threading.Thread(target=self.worker_loop, daemon=True)
        wt.start()

        while not self.stop_ev.is_set():
            r, _, _ = select.select([sock], [], [], 1.0)
            if r:
                for _ in range(256):
                    try:
                        pkt = sock.recv(1024)
                    except BlockingIOError:
                        break
                    if len(pkt) < 16:
                        continue
                    magic, kind = struct.unpack_from("<II", pkt, 0)
                    if magic != MSG_MAGIC:
                        continue
                    if kind == 1:  # DSC miss PC
                        (pc,) = struct.unpack_from("<Q", pkt, 8)
                        d = self.dsc.dylib_of(pc)
                        if d:
                            self.enqueue_dsc(d)
                    elif kind == 2 and len(pkt) >= 28:  # APP_MACHO
                        base_va, app_hash = struct.unpack_from("<QQ", pkt, 8)
                        path = pkt[24:].split(b"\x00", 1)[0].decode("utf-8", "ignore")
                        self.enqueue_app(path, base_va, app_hash)
                    elif kind == 3:  # HOT_PC telemetry for Auto-PGO
                        (pc,) = struct.unpack_from("<Q", pkt, 8)
                        self.hot_pcs[pc] += 1
                        d = self.dsc.dylib_of(pc)
                        if d and d not in self.base_dylibs:
                            key = f"dsc:{d}"
                            if key in self.key_to_slot:
                                self.mod_hot_hits[key] += 1
                                if self.mod_hot_hits[key] == 80:
                                    self.maybe_enqueue_pgo_upgrade(key)
                            else:
                                self.enqueue_dsc(d, weight=1, from_hot_poll=True)

            now = time.monotonic()
            if now - self.last_hot_flush > 30.0:
                self._flush_hot_file()
                self.last_hot_flush = now

        self._flush_hot_file()
        sock.close()
        try:
            os.unlink(self.sock_path)
        except Exception:
            pass
        self.reg_mm.close()
        os.close(self.reg_fd)
        self.log("stopped cleanly")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache-dir", default="/home/gpu/idroid/data/aot-cache")
    ap.add_argument("--dsc-dir", default="/home/gpu/idroid/data/root/private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld")
    ap.add_argument("--aot-bin", default="/home/gpu/idroid/repo/tools/idroid-aot/idroid-aot")
    ap.add_argument("--base-aot", default="/home/gpu/idroid/data/idroid_aot_v1.bin")
    ap.add_argument("--sock", default="/tmp/idroid-aotd.sock")
    ap.add_argument("--cpus", default="32-47")
    ap.add_argument("--jobs", type=int, default=16)
    args = ap.parse_args()

    daemon = AotDaemon(args)
    signal.signal(signal.SIGTERM, lambda *_: daemon.stop_ev.set())
    signal.signal(signal.SIGINT, lambda *_: daemon.stop_ev.set())
    daemon.serve()


if __name__ == "__main__":
    main()
