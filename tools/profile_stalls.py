"""Correlate sampled translated callers with frame gaps in a recorded gesture."""
import bisect
import collections
import json
import struct
import sys
from pathlib import Path
import profile_1000hz as prof

def analyze(prefix):
    frames = json.loads(Path(prefix+'.frames').read_text().splitlines()[0])
    times = [frames['start']] + [f[0] for f in frames['frames']]
    stamps = Path(prefix+'.meta').read_bytes()
    callers = Path(prefix+'.meta.stack').read_bytes()
    assert len(stamps)*8 == len(callers)
    _, offsets, pcs = prof.build_llvm_aot_reverse_map(prof.LLVM_AOT_FILE)
    dsc = prof.DyldCacheIndex(prof.CACHE_DIR)
    hot = [collections.Counter(),collections.Counter()]
    n = [0,0]
    for i,(ns,_) in enumerate(struct.iter_unpack('<QQ',stamps)):
        at = bisect.bisect_right(times, ns/1e9)
        if not 0 < at < len(times):
            continue
        slow = int(times[at] - times[at-1] > .045)
        n[slow] += 1
        seen = set()
        for off in struct.unpack_from('<16Q',callers,i*128):
            if not off:
                break
            j = bisect.bisect_right(offsets,off-1)-1
            if j >= 0:
                seen.add(pcs[j])
        hot[slow].update(seen)
    print('Samples during smooth / delayed frames', n)
    for pc,cnt in hot[1].most_common(24):
        info = dsc.resolve(pc)
        if info:
            print(f"{pc:x} {hot[0][pc]/max(1,n[0]):5.1%} {cnt/max(1,n[1]):5.1%}", info[0], info[3])

if __name__ == '__main__':
    analyze(sys.argv[1])
