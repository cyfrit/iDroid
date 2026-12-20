// SPDX-License-Identifier: GPL-3.0-or-later

// Exercise the loader on a synthetic cache and run the resulting code on arm64.
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <cerrno>
#include <csignal>
#include <cstdlib>

namespace idroid::loader {
static bool deny_exec;
static bool lose_destination;
static void* mremap(void* from, size_t old_size, size_t size, int flags, void* to) {
  if (lose_destination) {
    if (!(flags & MREMAP_FIXED) || munmap(to, size)) std::abort();
    lose_destination = false;
    errno = ENOMEM;
    return MAP_FAILED;
  }
  return ::mremap(from, old_size, size, flags, to);
}
static int mprotect(void* addr, size_t len, int prot) {
  if (deny_exec && (prot & PROT_EXEC)) return -1;
  return ::mprotect(addr, len, prot);
}
}
#include "../../kernel/loader.cpp"
#include "../../kernel/maps_reader.h"

using namespace idroid;

#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "FAIL %s\n", #cond); std::abort(); } } while (0)

// Reserve the branch span ourselves. Offer a single guest page beyond the
// fast-SVC reach, on a host page boundary even on 64 KiB Linux.
constexpr uint64_t base = vm::kSharedRegionBase;
constexpr uint64_t span = 1ull << 27;
const uint64_t stub = base + span - std::max<uint64_t>(vm::kPage, getpagesize());
static bool room, used;
static uint64_t run_base;
static int page_writes;

namespace idroid {
uint32_t g_log_mask;
void logf(const char*, ...) {}
void fatal(const char*, ...) { std::abort(); }
extern "C" void idroid_fast_svc_entry() { std::abort(); }
namespace vm {
bool is_free(uint64_t addr, uint64_t len) {
  return room && !used && addr == stub && len == kPage;
}
void mark(uint64_t addr, uint64_t len, bool in_use) {
  CHECK(is_free(addr, len) && in_use);
  used = true;
}
void release(uint64_t addr, uint64_t len) {
  CHECK(addr == stub && len == kPage && !used);
  CHECK(mprotect(reinterpret_cast<void*>(addr), len, PROT_NONE) == 0);
}
bool write_code(uint64_t addr, const void* data, size_t len, bool) {
  CHECK(len == kPage);
  if (run_base) {
    CHECK(addr == run_base || addr == run_base + 3 * kPage);
    ++page_writes;
  } else {
    CHECK(used && addr == base);
  }
  auto* p = reinterpret_cast<char*>(addr);
  auto* start = reinterpret_cast<char*>(addr & ~(uint64_t(getpagesize()) - 1));
  size_t size = p + len - start;
  if (mprotect(start, size, PROT_READ | PROT_WRITE)) return false;
  memcpy(p, data, len);
  __builtin___clear_cache(p, p + len);
  return mprotect(start, size, PROT_READ | PROT_EXEC) == 0;
}
}  // namespace vm
}  // namespace idroid

// Execute a single read into x8 with the guest's TLS convention. Return the
// value and x18, checking that the branch through the stub preserved NZCV.
struct Result { uint64_t value, x18; };
extern "C" Result read_tsd(const void* site, ThreadHost* th, uint64_t scratch);
asm(R"(
.text
.balign 4
read_tsd:
    stp x18, x30, [sp, #-16]!
    mrs x9, tpidr_el0
    msr tpidr_el0, x1
    mov x18, x2
    cmp x2, #0
    mrs x10, nzcv
    blr x0
    mrs x11, nzcv
    cmp x10, x11
    csel x0, x8, xzr, eq
    mov x1, x18
    msr tpidr_el0, x9
    ldp x18, x30, [sp], #16
    ret
)");

static void check_run_identity(uint64_t lo, uint64_t size) {
  using namespace idroid::loader;
  // Query an untouched page through the same maps reader as proc_info.
  g_nexec_maps = 1;
  g_exec_maps[0] = {lo - size, lo + size};
  g_exec_sources[0].host_path = "/cache/dyld_shared_cache_arm64e.01";
  g_exec_sources[0].file_off = 2 * size;
  int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
  CHECK(fd >= 0);
  bool found = false;
  const uint64_t middle = lo + vm::kPage;
  memobj::scan_maps_fd(fd, middle, [&](uint64_t a, uint64_t b, uint64_t off, int, bool, const char* name) {
    CHECK(a <= middle && middle < b);
    const char* path = cache_region_path(name, a, b, off);
    CHECK(!strcmp(path, "/cache/dyld_shared_cache_arm64e.01"));
    CHECK(off + middle - a == 3 * size + vm::kPage);
    found = true;
    return false;
  });
  CHECK(close(fd) == 0 && found);
  uint64_t off = vm::kPage;
  const char* other = "/memfd:ikernel-shared (deleted)";
  CHECK(cache_region_path(other, middle, lo + size, off) == other && off == vm::kPage);
  const char* tsd = "/memfd:ikernel-tsd (deleted)";
  CHECK(cache_region_path(tsd, middle, lo + size + 1, off) == tsd && off == vm::kPage);
  CHECK(cache_region_path(tsd, middle, lo + size, off) == g_exec_sources[0].host_path.c_str());
  CHECK(off == 3 * size + vm::kPage);
  g_nexec_maps = 0;
}

// A run can span an untouched page. Preserve earlier overlays there and
// verify that subsequent writes in a child stay private.
static void check_tsd_run() {
  using namespace idroid::loader;
  constexpr size_t size = 4 * vm::kPage;
  auto* data = static_cast<uint32_t*>(mmap(nullptr, 2 * size, PROT_READ | PROT_WRITE,
                                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
  CHECK(data != MAP_FAILED);
  const uint64_t lo = vm::round_up(reinterpret_cast<uint64_t>(data));
  auto* p = reinterpret_cast<uint32_t*>(lo);
  constexpr size_t last = size / 4 - 1;
  p[0] = p[last] = 1;
  p[last / 2] = 2;
  CHECK(::mprotect(p, size, PROT_READ | PROT_EXEC) == 0);
  const TSDSites sites{{lo, 3}, {lo + size - 4, 4}};
  CHECK(!map_tsd_run(sites, 0, 2, {lo, lo + size - 1}));
  g_corecrypto = {lo + vm::kPage, lo + 2 * vm::kPage};
  CHECK(!map_tsd_run(sites, 0, 2, {lo, lo + size}));
  g_corecrypto = {};
  CHECK(p[0] == 1 && p[last] == 1);

  // Exceeding RLIMIT_FSIZE in a memfd write would kill this child.
  pid_t child = fork();
  CHECK(child >= 0);
  if (!child) {
    struct rlimit limit;
    CHECK(getrlimit(RLIMIT_FSIZE, &limit) == 0);
    limit.rlim_cur = std::min<rlim_t>(limit.rlim_cur, size / 2);
    CHECK(setrlimit(RLIMIT_FSIZE, &limit) == 0);
    CHECK(signal(SIGXFSZ, SIG_DFL) != SIG_ERR);
    auto copy = sites;
    run_base = lo;
    patch_tsd_branches(copy, {lo, lo + size});
    CHECK(page_writes == 2 && p[0] == 3 && p[last / 2] == 2 && p[last] == 4);
    _exit(0);
  }
  int status;
  CHECK(waitpid(child, &status, 0) == child && status == 0);
  puts("ok TSD page fallback under RLIMIT_FSIZE");
  if (map_tsd_run(sites, 0, 2, {lo, lo + size})) {
    CHECK(p[0] == 3 && p[last / 2] == 2 && p[last] == 4);
    // The destination is already gone when the fixed remap fails.
    lose_destination = true;
    const TSDSites again{{lo, 6}, {lo + size - 4, 7}};
    CHECK(map_tsd_run(again, 0, 2, {lo, lo + size}));
    CHECK(!lose_destination && p[0] == 6 && p[last / 2] == 2 && p[last] == 7);

    check_run_identity(lo, size);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
      if (::mprotect(p, size, PROT_READ | PROT_WRITE)) _exit(1);
      p[0] = 5;
      _exit(0);
    }
    CHECK(waitpid(pid, &status, 0) == pid && status == 0 && p[0] == 6);
    puts("ok TSD file identity, remap recovery and private child writes");
  } else {
    // A host may deny executable memfds. The regular writer must still
    // have a complete source mapping.
    CHECK(p[0] == 1 && p[last / 2] == 2 && p[last] == 1);
    puts("skip TSD run recovery: executable memfd unavailable");
  }
  munmap(data, 2 * size);
}

static void check_cache() {
  using namespace idroid::loader;
  auto* cache = static_cast<uint8_t*>(mmap(reinterpret_cast<void*>(base), span, PROT_NONE,
                                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0));
  CHECK(cache == reinterpret_cast<void*>(base));
  CHECK(::mprotect(cache, vm::kPage, PROT_READ | PROT_WRITE) == 0);
  // One image, one segment, one section. The word after the section is
  // another mov from x18 that must never become a branch.
  g_cache.base = base;
  g_nexec_maps = 1;
  g_exec_maps[0] = {base, base + vm::kPage};
  auto put32 = [](uint8_t* p, uint32_t v) { memcpy(p, &v, 4); };
  auto put64 = [](uint8_t* p, uint64_t v) { memcpy(p, &v, 8); };
  put32(cache + 0x1c0, 0x200);
  put32(cache + 0x1c4, 1);
  put64(cache + 0x200, base + 0x400);
  put32(cache + 0x218, 0x300);
  auto* name = reinterpret_cast<char*>(cache + 0x300);
  auto* mh = cache + 0x400;
  put32(mh, macho::kMagic64);
  put32(mh + 16, 1);
  put32(mh + 20, 72 + 80);
  auto* seg = mh + 32;
  put32(seg, 0x19);
  put32(seg + 4, 72 + 80);
  memcpy(seg + 8, "__TEXT", 7);
  put64(seg + 24, base + 0x400);
  put64(seg + 32, 0x800);
  put32(seg + 60, 5);
  put32(seg + 64, 1);
  auto* sec = seg + 72;
  memcpy(sec, "__text", 7);
  memcpy(sec + 16, "__TEXT", 7);
  constexpr uint64_t pc = base + 0x800;
  put64(sec + 32, pc);
  put64(sec + 40, 8);
  put32(sec + 64, 0x80000400u);
  auto* code = reinterpret_cast<uint32_t*>(pc);
  code[0] = code[2] = 0xaa1203e8u;  // mov x8, x18
  code[1] = 0xd65f03c0u;           // ret
  code[3] = code[5] = code[1];
  code[4] = 0xaa1203f2u;           // mov x18, x18
  code[6] = 0xaa1203e8u;
  auto selected = [&] {
    std::vector<vm::Range> text;
    patch_shared_cache_fast_svc(text);
    if (text.empty()) return false;
    CHECK(text.size() == 1 && text[0].lo == pc && text[0].hi == pc + 8);
    return true;
  };
  for (const char* path : {"/usr/lib/system/libcorecrypto.dylib", "/usr/lib/libother.dylib",
                           "/usr/lib/libobjc.A.dylib.extra", "/app/libobjc.A.dylib",
                           "/usr/lib/system/plugins/libother.dylib", "/app/libsystem_malloc.dylib"}) {
    strcpy(name, path);
    CHECK(!selected());
  }
  for (const char* path : {"/usr/lib/system/libsystem_pthread.dylib", "/usr/lib/system/libsystem_platform.dylib",
                           "/usr/lib/system/libdispatch.dylib", "/usr/lib/system/libsystem_malloc.dylib",
                           "/usr/lib/libobjc.A.dylib"}) {
    strcpy(name, path);
    CHECK(selected());
  }
  put32(sec + 64, 0x400);
  CHECK(!selected());  // mixed instructions and data
  put32(sec + 64, 0x80000400u);
  memcpy(sec, "__const", 8);
  CHECK(!selected());
  memcpy(sec, "__text", 7);
  put64(seg + 32, 0x404);
  CHECK(!selected());  // extends beyond its segment
  put64(seg + 32, 0x800);
  g_exec_maps[0].hi = pc + 4;
  CHECK(!selected());  // extends beyond the executable mapping
  g_exec_maps[0].hi = base + vm::kPage;
  CHECK(selected());
  uint32_t branch;
  CHECK(!encode_b(pc, pc + span, &branch));
  CHECK(!encode_b(pc, pc - span - 4, &branch));
  CHECK(::mprotect(cache, vm::kPage, PROT_READ | PROT_EXEC) == 0);
  const char* tmp = getenv("TMPDIR");
  if (!tmp || !*tmp) tmp = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";
  char path[1024];
  snprintf(path, sizeof path, "%s/tsd.XXXXXX", tmp);
  CHECK(mkdtemp(path));
  int dir = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  CHECK(dir >= 0);
  const std::vector<vm::Range> legacy{{pc, pc + 8}};
  patch_tsd_reads(dir, legacy);
  CHECK(!used && !g_nro_ranges && code[0] == 0xaa1203e8u);
  room = deny_exec = true;
  patch_tsd_reads(dir, legacy);
  CHECK(!used && !g_nro_ranges && code[0] == 0xaa1203e8u);
  deny_exec = false;

  // A malformed tail must discard the whole index, including valid entries.
  constexpr char file[] = "idroid-tsd-180000000";
  memcpy(g_exec_sources[0].uuid, "0123456789abcdef", 16);
  uint8_t index[64]{};
  memcpy(index, "TSD1", 4);
  memcpy(index + 8, g_exec_sources[0].uuid, 16);
  put64(index + 24, base);
  auto save = [&](uint32_t count, size_t size) {
    put32(index + 4, count);
    int fd = openat(dir, file, O_CREAT | O_TRUNC | O_WRONLY, 0600);
    CHECK(fd >= 0 && write(fd, index, size) == static_cast<ssize_t>(size));
    CHECK(close(fd) == 0);
  };
  auto rejected = [&](uint32_t count = 2, size_t size = 48) {
    save(count, size);
    TSDSites sites;
    CHECK(!read_tsd_index(dir, 0, sites) && sites.empty());
  };
  save(0, 32);
  patch_tsd_reads(dir, legacy);  // a valid empty index suppresses the heuristic
  CHECK(!used && code[0] == 0xaa1203e8u);
  put64(index + 32, (pc << 5) | 8);
  put64(index + 40, ((pc + 16) << 5) | 18);
  rejected(2, 47);
  rejected(2, 49);
  rejected(UINT32_MAX);
  put64(index + 40, ((pc + 16) << 5) | 31);
  rejected();
  put64(index + 40, ((pc + 16) << 5) | 18);
  for (int offset : {3, 8, 24}) {
    index[offset] ^= 1;
    rejected();
    index[offset] ^= 1;
  }
  for (uint64_t at : {pc, pc - 4, pc + 2, base + vm::kPage}) {
    put64(index + 40, (at << 5) | 8);
    rejected();
  }
  patch_tsd_reads(dir, legacy);  // unusable index falls back to the old cache path
  CHECK(used && g_nro_ranges == 1 && g_ro_ranges[0].lo == stub && g_ro_ranges[0].hi == stub + vm::kPage);
  CHECK(code[2] == 0xaa1203e8u);
  ThreadHost threads[2]{};
  threads[0].tsd = reinterpret_cast<uint64_t>(&threads[0].tsd);
  CHECK(read_tsd(code, &threads[0], 0x1a7c).value == threads[0].tsd);

  // Repeat for an image outside the legacy set. Only its indexed moves
  // should branch, even when the same instruction appears right beside one.
  CHECK(::mprotect(cache, vm::kPage, PROT_READ | PROT_WRITE) == 0);
  code[0] = code[2];
  strcpy(name, "/usr/lib/libother.dylib");
  CHECK(!selected());
  CHECK(::mprotect(cache, vm::kPage, PROT_READ | PROT_EXEC) == 0);
  used = false;
  g_nro_ranges = 0;
  put64(index + 40, ((pc + 8) << 5) | 9);  // destination changed
  put64(index + 48, ((pc + 16) << 5) | 18);
  put64(index + 56, ((pc + 24) << 5) | 8);
  g_corecrypto = {pc + 24, pc + 28};
  save(4, sizeof index);
  patch_tsd_reads(dir, {});
  CHECK(used && g_nro_ranges == 1 && g_ro_ranges[0].lo == stub);
  CHECK(code[2] == 0xaa1203e8u && code[6] == 0xaa1203e8u);
  CHECK(unlinkat(dir, file, 0) == 0 && close(dir) == 0 && rmdir(path) == 0);
  const uint64_t values[] = {0, 0x40, 0x90, 0x494, 0x1a7c, pc};
  for (auto& th : threads) {
    th.tsd = reinterpret_cast<uint64_t>(&th.tsd);
    for (uint64_t scratch : values) {
      Result r = read_tsd(code, &th, scratch);
      CHECK(r.value == th.tsd && r.x18 == scratch);
      CHECK(read_tsd(code + 2, &th, scratch).value == scratch);
      CHECK(read_tsd(code + 4, &th, scratch).x18 == th.tsd);
    }
  }
  munmap(cache, span);
}

int main() {
  if (!loader::is_tsd_read(0xaa1203e8u) ||  // mov x8, x18
      loader::is_tsd_read(0xaa1203f2u) ||   // mov x18, x18
      loader::is_tsd_read(0xaa1203ffu) ||   // mov xzr, x18
      loader::is_tsd_read(0x2a1203e8u) ||   // mov w8, w18
      loader::is_tsd_read(0xaa1103e8u)) {   // mov x8, x17
    puts("FAIL TSD instruction matching");
    return 1;
  }
  check_tsd_run();
  check_cache();
  puts("ok TSD reads follow ThreadHost and preserve x18");
  return 0;
}
