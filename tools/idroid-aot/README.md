# iDroid Linux AOT and performance checks

This compiler targets x86-64 Zen 4 and the installed iOS 27.2.1 shared cache. The
guest must use direct addressing. The generated native image contains machine
code for the selected libraries. Rebuild it on the development host when the
firmware changes. The runtime loads the image before guest processes fork.

## Build and check an image

Run these commands from ~/idroid/repo on the development host. LLVM 18,
clang++-18 and Zig 0.17 are used there. Build output goes to a separate path so
the current instance keeps its mappings until a planned restart.

```bash
export PATH="$HOME/.local/bin:$PATH"
taskset -c 32-47 tools/idroid-aot/build.sh
taskset -c 32-63,80-159 tools/idroid-aot/idroid-aot --jobs 100 \
  --profile "$HOME/idroid/resume/hot.txt" --batch-size 512 --outline-cold \
  --out "$HOME/idroid/resume/candidate.aot"
taskset -c 32-55 tools/idroid-aot/verify.sh "$HOME/idroid/resume/candidate.aot"
```

Each profile line contains a hexadecimal guest function address followed by a
decimal sample count. Repeat --profile to combine traces. Without a profile the
default library selection is compiled in cache order. --outline-cold runs the
LLVM machine outliner only after finishing every batch containing sampled code.
This phase boundary matters because LLVM's switch affects the entire process.

The instruction differential compares registers, NZCV, stack and data against
the interpreter for eligible leaf functions. A separate image built with
--no-hle exercises the original ARM instructions for QuartzCore and libate.
Native library replacements have ABI tests, including guard pages and the
return-value ownership handoff. These tests use addresses specific to the
installed shared cache. The synthetic table tests check all indices and vector
register overlap. Launch and gesture tests cover additional non-leaf paths.

## Measurement

Run tools/idroid-aot/benchmark.sh with a new output directory and either 60 or
120 as the touch frequency. It operates the development panel on port 8080.
The Settings icon must be in the third column of the fourth row. Home is sent
twice before each workload to exit apps and reset the selected page.

The first workload warms up the system. The three numbered runs measure
without sampling. A separate trace correlates guest callers with frame gaps.
Sampled caller addresses are candidates found on the stack, so a caller may
appear more than once in one chain. The report counts each at most once per
sample. The trace must be analyzed against the same AOT image.

Frame arrival measures the stream at the host. Active windows cover the first
4 seconds of drag, 450 ms per swipe and 3 seconds of scrolling. The full
duration also includes stationary intervals. The first large fragment after an
input is a proxy and does not establish physical display latency.

## Cache lifetime

Each shared JIT shard appends code into its own range. Only fully populated
2 MiB intervals of a persisted shard can be promoted. The mutable tail,
header, page table and fault metadata stay file backed. Warm code is copied
once before fork, then made read-only and executable. The startup script sets
IDROID_AOT_THP and IDROID_JIT_THP to 1. Set either to 0 to compare the ordinary
file mapping. Inspect AnonHugePages in the development process's smaps to
verify actual promotion. Replacing the native image or kernel invalidates
the persisted JIT cache. Never truncate a file backing a running instance.
