// SPDX-License-Identifier: GPL-3.0-or-later
#if defined(_WIN32)

#include "win_vm.h"
#include "win_fd.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <vector>

namespace idroid::win {
namespace {

constexpr uint64_t kGran = 0x10000;  // Windows 64 KiB allocation granularity
constexpr uint64_t kHostPage = 0x1000;

using FnVirtualAlloc2 = PVOID(WINAPI*)(HANDLE, PVOID, SIZE_T, ULONG, ULONG,
                                       MEM_EXTENDED_PARAMETER*, ULONG);
using FnMapViewOfFile3 = PVOID(WINAPI*)(HANDLE, HANDLE, PVOID, ULONG64, SIZE_T, ULONG, ULONG,
                                        MEM_EXTENDED_PARAMETER*, ULONG);
using FnUnmapViewOfFile2 = BOOL(WINAPI*)(HANDLE, PVOID, ULONG);
using FnDiscardVirtualMemory = DWORD(WINAPI*)(PVOID, SIZE_T);

FnVirtualAlloc2 g_VirtualAlloc2 = nullptr;
FnMapViewOfFile3 g_MapViewOfFile3 = nullptr;
FnUnmapViewOfFile2 g_UnmapViewOfFile2 = nullptr;
FnDiscardVirtualMemory g_DiscardVirtualMemory = nullptr;

void resolve_vm_apis() {
  static bool done = false;
  if (done) return;
  done = true;
  HMODULE kbase = GetModuleHandleW(L"kernelbase.dll");
  if (!kbase) kbase = LoadLibraryW(L"kernelbase.dll");
  if (kbase) {
    g_VirtualAlloc2 = reinterpret_cast<FnVirtualAlloc2>(GetProcAddress(kbase, "VirtualAlloc2"));
    g_MapViewOfFile3 = reinterpret_cast<FnMapViewOfFile3>(GetProcAddress(kbase, "MapViewOfFile3"));
    g_UnmapViewOfFile2 =
        reinterpret_cast<FnUnmapViewOfFile2>(GetProcAddress(kbase, "UnmapViewOfFile2"));
    g_DiscardVirtualMemory =
        reinterpret_cast<FnDiscardVirtualMemory>(GetProcAddress(kbase, "DiscardVirtualMemory"));
  }
}

// POSIX PROT_* / MAP_* constants (must match posix_compat/sys/mman.h)
constexpr int kProtNone = 0;
constexpr int kProtRead = 1;
constexpr int kProtWrite = 2;
constexpr int kProtExec = 4;

constexpr int kMapShared = 0x01;
constexpr int kMapPrivate = 0x02;
constexpr int kMapFixed = 0x10;
constexpr int kMapAnon = 0x20;
constexpr int kMapFixedNoReplace = 0x100000;

constexpr int kMadvDontNeed = 4;
constexpr int kMadvFree = 8;
constexpr int kMadvRemove = 9;

DWORD prot_to_win(int prot) {
  // Always grant read when exec is requested; x86-64 JIT executes guest code as data reads
  // (never native host execute on guest ARM64 bytes), so PAGE_READONLY / PAGE_READWRITE
  // suffices and stays W^X clean on Windows!
  if ((prot & (kProtRead | kProtWrite | kProtExec)) == kProtNone) return PAGE_NOACCESS;
  if (prot & kProtWrite) return PAGE_READWRITE;
  return PAGE_READONLY;
}

int win_to_prot(DWORD p) {
  switch (p & 0xFF) {
    case PAGE_NOACCESS: return kProtNone;
    case PAGE_READONLY: return kProtRead;
    case PAGE_READWRITE:
    case PAGE_WRITECOPY: return kProtRead | kProtWrite;
    case PAGE_EXECUTE: return kProtExec;
    case PAGE_EXECUTE_READ: return kProtRead | kProtExec;
    case PAGE_EXECUTE_READWRITE:
    case PAGE_EXECUTE_WRITECOPY: return kProtRead | kProtWrite | kProtExec;
    default: return kProtNone;
  }
}

enum class SpanKind : uint8_t {
  Placeholder,  // Free MEM_RESERVE_PLACEHOLDER block (64 KiB aligned)
  PrivateRes,   // Private MEM_RESERVE block (64 KiB aligned; individual 4 KiB pages committed/decommitted)
  MappedView,   // MapViewOfFile3 view (64 KiB aligned)
};

struct VmSpan {
  uint64_t lo;
  uint64_t hi;
  SpanKind kind;
  HANDLE section = nullptr;  // for MappedView (kept open until unmapped if needed)
  bool shared = false;
  uint64_t file_offset = 0;
  bool immutable_file = false;
  uint64_t logical_hi = 0;   // logical end for sub-64KiB shared MappedView
};

SRWLOCK g_vm_lock = SRWLOCK_INIT;
uint64_t g_arena_host_lo = 0;
uint64_t g_arena_host_hi = 0;
std::vector<VmSpan> g_spans;  // sorted, contiguous partition of [g_arena_host_lo, g_arena_host_hi)

// Demand-committed ranges inside PrivateRes spans:
// - MAP_PRIVATE | PROT_WRITE file mappings >= 64 KiB (dyld_shared_cache .dylddata):
//   avoids Windows PAGE_WRITECOPY upfront commit charge (~220 MiB/process -> ~2 MiB/process!).
// - Large anonymous mappings >= 256 KiB (8 MiB guest stacks, 4 MiB malloc regions):
//   avoids committing untouched pages until first access.
struct LazyFile {
  std::atomic<int> refs{1};
  HANDLE h = INVALID_HANDLE_VALUE;
  void retain() { refs.fetch_add(1, std::memory_order_relaxed); }
  void release() {
    if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
      if (h != INVALID_HANDLE_VALUE && h != nullptr) CloseHandle(h);
      delete this;
    }
  }
};

struct LazyRange {
  uint64_t lo;
  uint64_t hi;
  LazyFile* file;     // nullptr for anonymous; refcounted duplicated HANDLE for file-backed
  uint64_t file_off;  // byte offset corresponding to `lo`
  DWORD win_prot;     // PAGE_NOACCESS / PAGE_READONLY / PAGE_READWRITE
};

SRWLOCK g_lazy_lock = SRWLOCK_INIT;
std::vector<LazyRange> g_lazy_ranges;

// g_lazy_ranges is sorted, disjoint, and accessed under g_lazy_lock.
// Splitting at the endpoints lets removal edit just the affected interval.
// In particular, unrelated heap mappings no longer copy the full table.
auto first_lazy_after(uint64_t addr) {
  return std::upper_bound(g_lazy_ranges.begin(), g_lazy_ranges.end(), addr,
                          [](uint64_t a, const LazyRange& r) { return a < r.hi; });
}

void split_lazy_locked(uint64_t at) {
  auto it = first_lazy_after(at);
  if (it == g_lazy_ranges.end() || it->lo >= at) return;
  LazyRange right = *it;
  right.file_off += at - right.lo;
  right.lo = at;
  if (right.file) right.file->retain();
  it->hi = at;
  g_lazy_ranges.insert(it + 1, right);
}

void lazy_erase_locked(uint64_t lo, uint64_t hi) {
  auto begin = first_lazy_after(lo);
  if (begin == g_lazy_ranges.end() || begin->lo >= hi) return;
  split_lazy_locked(lo);
  split_lazy_locked(hi);
  begin = first_lazy_after(lo);
  auto end = first_lazy_after(hi);
  for (auto it = begin; it != end; ++it) if (it->file) it->file->release();
  g_lazy_ranges.erase(begin, end);
}

void lazy_erase_range(uint64_t lo, uint64_t hi) {
  if (hi <= lo) return;
  AcquireSRWLockExclusive(&g_lazy_lock);
  lazy_erase_locked(lo, hi);
  ReleaseSRWLockExclusive(&g_lazy_lock);
}

void lazy_add_range(uint64_t lo, uint64_t hi, LazyFile* file, uint64_t file_off, DWORD win_prot) {
  AcquireSRWLockExclusive(&g_lazy_lock);
  lazy_erase_locked(lo, hi);
  g_lazy_ranges.insert(first_lazy_after(lo), {lo, hi, file, file_off, win_prot});
  ReleaseSRWLockExclusive(&g_lazy_lock);
}

void lazy_update_prot(uint64_t lo, uint64_t hi, DWORD win_prot) {
  if (hi <= lo) return;
  AcquireSRWLockExclusive(&g_lazy_lock);
  split_lazy_locked(lo);
  split_lazy_locked(hi);
  for (auto it = first_lazy_after(lo); it != g_lazy_ranges.end() && it->lo < hi; ++it)
    it->win_prot = win_prot;
  ReleaseSRWLockExclusive(&g_lazy_lock);
}

inline uint64_t align_down_gran(uint64_t v) { return v & ~(kGran - 1); }
inline uint64_t align_up_gran(uint64_t v) { return (v + kGran - 1) & ~(kGran - 1); }
inline uint64_t align_down_page(uint64_t v) { return v & ~(kHostPage - 1); }
inline uint64_t align_up_page(uint64_t v) { return (v + kHostPage - 1) & ~(kHostPage - 1); }

bool in_arena(uint64_t addr, uint64_t len) {
  return g_arena_host_hi > g_arena_host_lo && addr >= g_arena_host_lo &&
         addr < g_arena_host_hi && len <= g_arena_host_hi - addr;
}

// Splits a single Placeholder span at `cut` (64 KiB aligned) using VirtualFree(MEM_PRESERVE_PLACEHOLDER).
bool split_placeholder_at(size_t idx, uint64_t cut) {
  VmSpan& s = g_spans[idx];
  if (cut <= s.lo || cut >= s.hi) return true;
  if (s.kind != SpanKind::Placeholder) return false;
  if (!VirtualFree(reinterpret_cast<void*>(s.lo), static_cast<SIZE_T>(cut - s.lo),
                   MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER)) {
    fprintf(stderr, "ikernel: split_placeholder_at failed s=[0x%llx,0x%llx) cut=0x%llx err=%lu\n",
            static_cast<unsigned long long>(s.lo), static_cast<unsigned long long>(s.hi),
            static_cast<unsigned long long>(cut), static_cast<unsigned long>(GetLastError()));
    fflush(stderr);
    return false;
  }
  VmSpan right{cut, s.hi, SpanKind::Placeholder, nullptr, false, 0};
  s.hi = cut;
  g_spans.insert(g_spans.begin() + static_cast<ptrdiff_t>(idx + 1), right);
  return true;
}

// Coalesces adjacent Placeholder spans around `idx`.
void coalesce_placeholders() {
  size_t i = 0;
  while (i + 1 < g_spans.size()) {
    if (g_spans[i].kind == SpanKind::Placeholder &&
        g_spans[i + 1].kind == SpanKind::Placeholder &&
        g_spans[i].hi == g_spans[i + 1].lo) {
      uint64_t lo = g_spans[i].lo;
      uint64_t total = g_spans[i + 1].hi - lo;
      if (VirtualFree(reinterpret_cast<void*>(lo), static_cast<SIZE_T>(total),
                      MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS)) {
        g_spans[i].hi = g_spans[i + 1].hi;
        g_spans.erase(g_spans.begin() + static_cast<ptrdiff_t>(i + 1));
        continue;
      }
    }
    ++i;
  }
}

struct SavedSlice {
  uint64_t addr;
  DWORD prot;
  std::vector<uint8_t> bytes;
};

void save_committed_slices(uint64_t lo, uint64_t hi, std::vector<SavedSlice>& out) {
  uint64_t cur = lo;
  while (cur < hi) {
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<void*>(cur), &mbi, sizeof(mbi)) == 0) break;
    uint64_t end =
        std::min<uint64_t>(hi, reinterpret_cast<uint64_t>(mbi.BaseAddress) + mbi.RegionSize);
    if (end <= cur) break;
    if (mbi.State == MEM_COMMIT && (mbi.Protect & 0xFF) != PAGE_NOACCESS) {
      SavedSlice sl;
      sl.addr = cur;
      sl.prot = mbi.Protect & 0xFF;
      if (sl.prot == PAGE_WRITECOPY) sl.prot = PAGE_READWRITE;
      sl.bytes.resize(static_cast<size_t>(end - cur));
      memcpy(sl.bytes.data(), reinterpret_cast<const void*>(cur), sl.bytes.size());
      out.push_back(std::move(sl));
    }
    cur = end;
  }
}

bool restore_private_span(size_t ph_idx, const std::vector<SavedSlice>& slices) {
  uint64_t slo = g_spans[ph_idx].lo;
  uint64_t shi = g_spans[ph_idx].hi;
  void* mem = g_VirtualAlloc2(GetCurrentProcess(), reinterpret_cast<void*>(slo),
                              static_cast<SIZE_T>(shi - slo),
                              MEM_RESERVE | MEM_REPLACE_PLACEHOLDER, PAGE_NOACCESS, nullptr, 0);
  if (!mem) return false;
  g_spans[ph_idx].kind = SpanKind::PrivateRes;
  for (const auto& sl : slices) {
    if (sl.addr < slo || sl.addr >= shi) continue;
    if (!VirtualAlloc(reinterpret_cast<void*>(sl.addr), sl.bytes.size(), MEM_COMMIT,
                      PAGE_READWRITE)) {
      return false;
    }
    memcpy(reinterpret_cast<void*>(sl.addr), sl.bytes.data(), sl.bytes.size());
    if (sl.prot != PAGE_READWRITE) {
      DWORD oldp = 0;
      VirtualProtect(reinterpret_cast<void*>(sl.addr), sl.bytes.size(), sl.prot, &oldp);
    }
  }
  return true;
}

// Turns any span overlapping [g_lo, g_hi) (64 KiB aligned) into a single exact Placeholder span,
// preserving any committed data in straddling portions outside [g_lo, g_hi).
// Returns its index in g_spans, or SIZE_MAX on error.
size_t prepare_exact_placeholder(uint64_t g_lo, uint64_t g_hi) {
  size_t i = static_cast<size_t>(std::upper_bound(g_spans.begin(), g_spans.end(), g_lo,
      [](uint64_t a, const VmSpan& s) { return a < s.hi; }) - g_spans.begin());
  while (i < g_spans.size()) {
    VmSpan& s = g_spans[i];
    if (s.hi <= g_lo) {
      ++i;
      continue;
    }
    if (s.lo >= g_hi) break;

    if (s.kind == SpanKind::Placeholder) {
      if (s.lo < g_lo) {
        if (!split_placeholder_at(i, g_lo)) return SIZE_MAX;
        ++i;
        continue;
      }
      if (s.hi > g_hi) {
        if (!split_placeholder_at(i, g_hi)) return SIZE_MAX;
      }
      ++i;
      continue;
    }

    // Non-placeholder span overlapping [g_lo, g_hi): save any live data outside [g_lo, g_hi)
    // before converting the span back to a placeholder, then restore the surviving edges!
    const uint64_t orig_lo = s.lo;
    const uint64_t orig_hi = s.hi;
    // Retain clean, uniformly read-only file views across a partial
    // replacement. A small overlay must not make the rest of a shared
    // cache image private. Fall back to saving slices for dirty views.
    struct Section {
      HANDLE handle = nullptr;
      ~Section() { if (handle) CloseHandle(handle); }
    } original;
    const uint64_t orig_offset = s.file_offset;
    MEMORY_BASIC_INFORMATION info{};
    if (s.kind == SpanKind::MappedView && s.immutable_file && s.section &&
        (orig_lo < g_lo || orig_hi > g_hi) &&
        VirtualQuery(reinterpret_cast<void*>(orig_lo), &info, sizeof info) &&
        info.Protect == PAGE_READONLY && info.RegionSize >= orig_hi - orig_lo)
      DuplicateHandle(GetCurrentProcess(), s.section, GetCurrentProcess(),
                      &original.handle, 0, FALSE, DUPLICATE_SAME_ACCESS);
    std::vector<SavedSlice> left_saved, right_saved;
    if (!original.handle) {
      if (orig_lo < g_lo) save_committed_slices(orig_lo, g_lo, left_saved);
      if (orig_hi > g_hi) save_committed_slices(g_hi, orig_hi, right_saved);
    }
    auto restore_edge = [&](size_t idx, const std::vector<SavedSlice>& saved) {
      if (!original.handle) return saved.empty() || restore_private_span(idx, saved);
      auto& edge = g_spans[idx];
      const uint64_t off = orig_offset + edge.lo - orig_lo;
      HANDLE view_handle = nullptr;
      if (!DuplicateHandle(GetCurrentProcess(), original.handle, GetCurrentProcess(),
                           &view_handle, 0, FALSE, DUPLICATE_SAME_ACCESS)) return false;
      if (!g_MapViewOfFile3(view_handle, GetCurrentProcess(), reinterpret_cast<void*>(edge.lo),
                            off, edge.hi - edge.lo, MEM_REPLACE_PLACEHOLDER, PAGE_READONLY, nullptr, 0)) {
        CloseHandle(view_handle);
        return false;
      }
      edge.section = view_handle;
      edge.kind = SpanKind::MappedView;
      edge.file_offset = off;
      edge.immutable_file = true;
      return true;
    };

    if (s.kind == SpanKind::MappedView) {
      if (!g_UnmapViewOfFile2(GetCurrentProcess(), reinterpret_cast<void*>(s.lo),
                              MEM_PRESERVE_PLACEHOLDER)) {
        fprintf(stderr, "ikernel: prepare UnmapViewOfFile2 failed lo=0x%llx err=%lu\n",
                static_cast<unsigned long long>(s.lo), static_cast<unsigned long>(GetLastError()));
        fflush(stderr);
        return SIZE_MAX;
      }
      if (s.section) CloseHandle(s.section);
      s.section = nullptr;
      s.kind = SpanKind::Placeholder;
      s.immutable_file = false;
      s.shared = false;
      s.file_offset = 0;
      s.logical_hi = 0;
    } else if (s.kind == SpanKind::PrivateRes) {
      if (!VirtualFree(reinterpret_cast<void*>(s.lo), static_cast<SIZE_T>(s.hi - s.lo),
                       MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER)) {
        fprintf(stderr, "ikernel: prepare VirtualFree(PrivateRes) failed [0x%llx,0x%llx) err=%lu\n",
                static_cast<unsigned long long>(s.lo), static_cast<unsigned long long>(s.hi),
                static_cast<unsigned long>(GetLastError()));
        fflush(stderr);
        return SIZE_MAX;
      }
      s.kind = SpanKind::Placeholder;
      s.immutable_file = false;
      s.shared = false;
      s.file_offset = 0;
      s.logical_hi = 0;
    }

    // Split off & restore any surviving left [orig_lo, g_lo) or right [g_hi, orig_hi) edges.
    if (orig_lo < g_lo) {
      if (!split_placeholder_at(i, g_lo)) return SIZE_MAX;
      if (!restore_edge(i, left_saved)) return SIZE_MAX;
      ++i;
    }
    if (orig_hi > g_hi) {
      if (!split_placeholder_at(i, g_hi)) return SIZE_MAX;
      if (!restore_edge(i + 1, right_saved)) return SIZE_MAX;
    }
    ++i;
  }

  // Coalesce all placeholder spans strictly inside [g_lo, g_hi) into one single span.
  auto first_it = std::lower_bound(g_spans.begin(), g_spans.end(), g_lo,
      [](const VmSpan& span, uint64_t a) { return span.lo < a; });
  const size_t first = static_cast<size_t>(first_it - g_spans.begin());
  if (first_it == g_spans.end() || first_it->lo != g_lo) {
    fprintf(stderr, "ikernel: prepare first==SIZE_MAX for [0x%llx,0x%llx) nspans=%zu\n",
            static_cast<unsigned long long>(g_lo), static_cast<unsigned long long>(g_hi),
            g_spans.size());
    fflush(stderr);
    return SIZE_MAX;
  }
  while (first + 1 < g_spans.size() && g_spans[first].hi < g_hi) {
    if (g_spans[first].kind != SpanKind::Placeholder ||
        g_spans[first + 1].kind != SpanKind::Placeholder) {
      return SIZE_MAX;
    }
    uint64_t total = g_spans[first + 1].hi - g_spans[first].lo;
    if (!VirtualFree(reinterpret_cast<void*>(g_spans[first].lo), static_cast<SIZE_T>(total),
                     MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS)) {
      fprintf(stderr, "ikernel: prepare coalesce failed [0x%llx,0x%llx) err=%lu\n",
              static_cast<unsigned long long>(g_spans[first].lo),
              static_cast<unsigned long long>(g_spans[first + 1].hi),
              static_cast<unsigned long>(GetLastError()));
      fflush(stderr);
      return SIZE_MAX;
    }
    g_spans[first].hi = g_spans[first + 1].hi;
    g_spans.erase(g_spans.begin() + static_cast<ptrdiff_t>(first + 1));
  }
  return (g_spans[first].lo == g_lo && g_spans[first].hi == g_hi) ? first : SIZE_MAX;
}

// Ensures every 64 KiB block covering [lo, hi) is backed by PrivateRes (converting Placeholders
// into 64 KiB PrivateRes chunks so 4 KiB-granularity VirtualAlloc(MEM_COMMIT) works anywhere).
bool ensure_private_res(uint64_t lo, uint64_t hi) {
  uint64_t g_lo = align_down_gran(lo);
  uint64_t g_hi = align_up_gran(hi);
  for (uint64_t cur = g_lo; cur < g_hi; cur += kGran) {
    // Find span covering `cur`
    auto it = std::upper_bound(g_spans.begin(), g_spans.end(), cur,
                               [](uint64_t a, const VmSpan& s) { return a < s.hi; });
    if (it == g_spans.end() || it->lo > cur) return false;
    if (it->kind == SpanKind::PrivateRes) continue;
    if (it->kind == SpanKind::MappedView) {
      // Save only the neighbours sharing a granule with the overlay.
      // prepare_exact_placeholder retains the unaffected outer spans.
      const uint64_t end = std::min(it->hi, g_hi);
      std::vector<SavedSlice> saved;
      if (cur < lo) save_committed_slices(cur, lo, saved);
      if (hi < end) save_committed_slices(hi, end, saved);
      const size_t idx = prepare_exact_placeholder(cur, end);
      if (idx == SIZE_MAX || !restore_private_span(idx, saved)) return false;
      cur = end - kGran;
      continue;
    }
    // Placeholder: split out just this 64 KiB chunk (or contiguous needed chunks) and replace with PrivateRes
    uint64_t chunk_end = std::min(it->hi, g_hi);
    size_t idx = prepare_exact_placeholder(cur, chunk_end);
    if (idx == SIZE_MAX) return false;
    void* mem = g_VirtualAlloc2(GetCurrentProcess(), reinterpret_cast<void*>(cur),
                                static_cast<SIZE_T>(chunk_end - cur),
                                MEM_RESERVE | MEM_REPLACE_PLACEHOLDER, PAGE_NOACCESS, nullptr, 0);
    if (!mem) return false;
    g_spans[idx].kind = SpanKind::PrivateRes;
    cur = chunk_end - kGran;
  }
  return true;
}

// Commits [lo, hi) across potentially multiple adjacent PrivateRes allocations.
bool commit_private_range(uint64_t lo, uint64_t hi, DWORD win_prot) {
  uint64_t cur = lo;
  while (cur < hi) {
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<void*>(cur), &mbi, sizeof(mbi)) == 0) return false;
    uint64_t end =
        std::min<uint64_t>(hi, reinterpret_cast<uint64_t>(mbi.BaseAddress) + mbi.RegionSize);
    if (end <= cur) return false;
    if (!VirtualAlloc(reinterpret_cast<void*>(cur), static_cast<SIZE_T>(end - cur), MEM_COMMIT,
                      win_prot)) {
      return false;
    }
    cur = end;
  }
  return true;
}

// Decommits [lo, hi) across potentially multiple adjacent PrivateRes allocations.
bool decommit_private_range(uint64_t lo, uint64_t hi) {
  uint64_t cur = lo;
  while (cur < hi) {
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<void*>(cur), &mbi, sizeof(mbi)) == 0) return false;
    uint64_t end =
        std::min<uint64_t>(hi, reinterpret_cast<uint64_t>(mbi.BaseAddress) + mbi.RegionSize);
    if (end <= cur) return false;
    if (mbi.State == MEM_COMMIT) {
      if (!VirtualFree(reinterpret_cast<void*>(cur), static_cast<SIZE_T>(end - cur),
                       MEM_DECOMMIT)) {
        return false;
      }
    }
    cur = end;
  }
  return true;
}

bool read_file_at(HANDLE h, int64_t offset, void* dst, size_t len) {
  uint8_t* p = static_cast<uint8_t*>(dst);
  size_t done = 0;
  while (done < len) {
    OVERLAPPED ov{};
    uint64_t pos = static_cast<uint64_t>(offset) + done;
    ov.Offset = static_cast<DWORD>(pos & 0xFFFFFFFFull);
    ov.OffsetHigh = static_cast<DWORD>(pos >> 32);
    DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - done, 0x10000000));
    DWORD got = 0;
    if (!ReadFile(h, p + done, chunk, &got, &ov)) {
      DWORD err = GetLastError();
      if (err == ERROR_HANDLE_EOF) break;
      return false;
    }
    if (got == 0) break;
    done += got;
  }
  if (done < len) memset(p + done, 0, len - done);
  return true;
}

}  // namespace

bool vm_reserve_arena(uint64_t guest_lo, uint64_t guest_hi, uintptr_t* out_guest_base) {
  resolve_vm_apis();
  if (!g_VirtualAlloc2 || !g_MapViewOfFile3 || !g_UnmapViewOfFile2) return false;
  if (guest_hi <= guest_lo) return false;
  const SIZE_T span = static_cast<SIZE_T>(guest_hi - guest_lo);

  // Attempt 1: exact single contiguous identity reservation at guest_lo (direct_base == 0).
  void* mem = g_VirtualAlloc2(GetCurrentProcess(), reinterpret_cast<void*>(guest_lo), span,
                              MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS, nullptr, 0);
  if (mem) {
    AcquireSRWLockExclusive(&g_vm_lock);
    g_arena_host_lo = guest_lo;
    g_arena_host_hi = guest_hi;
    g_spans.clear();
    g_spans.push_back({guest_lo, guest_hi, SpanKind::Placeholder, nullptr, false, 0, 0});
    ReleaseSRWLockExclusive(&g_vm_lock);
    if (out_guest_base) *out_guest_base = 0;
    return true;
  }

  // Attempt 2: something (e.g. host heap or injected DLL) sits inside [guest_lo, guest_hi).
  // Reserve every free 64 KiB-aligned hole inside [guest_lo, guest_hi) at its EXACT identity VA
  // so direct_base stays 0 and all guest pointers remain valid.
  AcquireSRWLockExclusive(&g_vm_lock);
  g_arena_host_lo = guest_lo;
  g_arena_host_hi = guest_hi;
  g_spans.clear();
  uint64_t cur = guest_lo;
  size_t reserved_bytes = 0;
  while (cur < guest_hi) {
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<void*>(cur), &mbi, sizeof(mbi)) == 0) break;
    uint64_t reg_end =
        std::min<uint64_t>(guest_hi, reinterpret_cast<uint64_t>(mbi.BaseAddress) + mbi.RegionSize);
    if (reg_end <= cur) break;
    if (mbi.State == MEM_FREE) {
      uint64_t rlo = align_up_gran(cur);
      uint64_t rhi = align_down_gran(reg_end);
      if (rhi > rlo) {
        void* p = g_VirtualAlloc2(GetCurrentProcess(), reinterpret_cast<void*>(rlo),
                                  static_cast<SIZE_T>(rhi - rlo),
                                  MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS, nullptr, 0);
        if (p) {
          g_spans.push_back({rlo, rhi, SpanKind::Placeholder, nullptr, false, 0, 0});
          reserved_bytes += static_cast<size_t>(rhi - rlo);
        }
      }
    }
    cur = reg_end;
  }
  ReleaseSRWLockExclusive(&g_vm_lock);
  if (reserved_bytes == 0) return false;
  if (out_guest_base) *out_guest_base = 0;
  return true;
}

void vm_for_each_host_hole(void (*fn)(uint64_t lo, uint64_t len)) {
  if (!fn || g_arena_host_hi <= g_arena_host_lo) return;
  AcquireSRWLockShared(&g_vm_lock);
  uint64_t cur = g_arena_host_lo;
  for (const auto& s : g_spans) {
    if (s.lo > cur) fn(cur, s.lo - cur);
    if (s.hi > cur) cur = s.hi;
  }
  if (cur < g_arena_host_hi) fn(cur, g_arena_host_hi - cur);
  ReleaseSRWLockShared(&g_vm_lock);
}

void* vm_mmap(void* addr, size_t len, int prot, int flags, int fd, int64_t offset) {
  resolve_vm_apis();
  if (len == 0) {
    errno = EINVAL;
    return reinterpret_cast<void*>(-1);
  }
  const size_t mapped_len = static_cast<size_t>(align_up_page(len));
  const bool is_anon = (flags & kMapAnon) != 0 || fd < 0;
  const bool is_shared = (flags & kMapShared) != 0;
  const bool is_fixed = (flags & (kMapFixed | kMapFixedNoReplace)) != 0;
  const uint64_t req_addr = reinterpret_cast<uint64_t>(addr);

  // Case 1: Host-side non-guest allocation (not fixed inside guest arena).
  if (!is_fixed || !in_arena(req_addr, mapped_len)) {
    if (is_anon) {
      void* p = VirtualAlloc(is_fixed ? addr : nullptr, mapped_len, MEM_RESERVE | MEM_COMMIT,
                             prot_to_win(prot));
      if (!p) {
        errno = win_err_to_errno(GetLastError());
        return reinterpret_cast<void*>(-1);
      }
      return p;
    }
    FdObj* f = fd_get(fd);
    if (!f || (f->kind != FdKind::File && f->kind != FdKind::MemFile && f->kind != FdKind::Section)) {
      if (f) f->release();
      errno = EBADF;
      return reinterpret_cast<void*>(-1);
    }
    HANDLE sec = nullptr;
    bool close_sec = false;
    if (f->kind == FdKind::Section) {
      sec = f->handle;
    } else {
      DWORD sec_prot = is_shared ? ((prot & kProtWrite) ? PAGE_READWRITE : PAGE_READONLY)
                                 : ((prot & kProtWrite) ? PAGE_WRITECOPY : PAGE_READONLY);
      sec = CreateFileMappingW(f->handle, nullptr, sec_prot, 0, 0, nullptr);
      close_sec = true;
    }
    if (!sec) {
      DWORD err = GetLastError();
      f->release();
      errno = win_err_to_errno(err);
      return reinterpret_cast<void*>(-1);
    }
    uint64_t aligned_off = static_cast<uint64_t>(offset) & ~(kGran - 1);
    size_t delta = static_cast<size_t>(static_cast<uint64_t>(offset) - aligned_off);
    DWORD access = is_shared ? ((prot & kProtWrite) ? FILE_MAP_WRITE : FILE_MAP_READ)
                             : ((prot & kProtWrite) ? FILE_MAP_COPY : FILE_MAP_READ);
    void* view = MapViewOfFile(sec, access, static_cast<DWORD>(aligned_off >> 32),
                               static_cast<DWORD>(aligned_off & 0xFFFFFFFFull),
                               mapped_len + delta);
    if (close_sec) CloseHandle(sec);
    f->release();
    if (!view) {
      errno = win_err_to_errno(GetLastError());
      return reinterpret_cast<void*>(-1);
    }
    return static_cast<uint8_t*>(view) + delta;
  }

  // Case 2: MAP_FIXED inside the guest placeholder arena [g_arena_host_lo, g_arena_host_hi).
  const uint64_t lo = align_down_page(req_addr);
  const uint64_t hi = align_up_page(req_addr + mapped_len);
  const bool gran_aligned = ((lo & (kGran - 1)) == 0) && ((hi & (kGran - 1)) == 0);

  AcquireSRWLockExclusive(&g_vm_lock);

  // Subcase 2a: PROT_NONE anonymous (unmap / return to reservation).
  if (is_anon && prot == kProtNone) {
    lazy_erase_range(lo, hi);
    // Releasing a subrange of an anonymous reservation must leave live
    // pages on either side mapped continuously. Converting the entire
    // allocation to a placeholder briefly unmaps them and can lose stores.
    auto span = std::upper_bound(g_spans.begin(), g_spans.end(), lo,
                                 [](uint64_t a, const VmSpan& s) { return a < s.hi; });
    if (span != g_spans.end() && span->lo <= lo && span->hi >= hi &&
        span->kind == SpanKind::PrivateRes && (lo != span->lo || hi != span->hi)) {
      bool ok = decommit_private_range(lo, hi);
      ReleaseSRWLockExclusive(&g_vm_lock);
      if (ok) return reinterpret_cast<void*>(lo);
      errno = ENOMEM;
      return reinterpret_cast<void*>(-1);
    }
    if (gran_aligned) {
      size_t idx = prepare_exact_placeholder(lo, hi);
      if (idx != SIZE_MAX) {
        coalesce_placeholders();
        ReleaseSRWLockExclusive(&g_vm_lock);
        return reinterpret_cast<void*>(lo);
      }
    } else if ((lo & (kGran - 1)) == 0) {
      // Unmapping a sub-64KiB shared MappedView back to a clean placeholder.
      auto it = std::upper_bound(g_spans.begin(), g_spans.end(), lo,
                                 [](uint64_t a, const VmSpan& s) { return a < s.hi; });
      if (it != g_spans.end() && it->kind == SpanKind::MappedView && it->lo == lo &&
          it->logical_hi > 0 && hi >= it->logical_hi) {
        size_t idx = prepare_exact_placeholder(it->lo, it->hi);
        if (idx != SIZE_MAX) {
          coalesce_placeholders();
          ReleaseSRWLockExclusive(&g_vm_lock);
          return reinterpret_cast<void*>(lo);
        }
      }
    }
    // Sub-64KiB guard page: ensure PrivateRes and decommit/NOACCESS just those pages.
    if (ensure_private_res(lo, hi) && decommit_private_range(lo, hi)) {
      ReleaseSRWLockExclusive(&g_vm_lock);
      return reinterpret_cast<void*>(lo);
    }
    ReleaseSRWLockExclusive(&g_vm_lock);
    errno = ENOMEM;
    return reinterpret_cast<void*>(-1);
  }

  // Subcase 2b: File-backed (or MemFile / Win32 Section) mapping.
  if (!is_anon) {
    lazy_erase_range(lo, hi);
    FdObj* f = fd_get(fd);
    if (!f || (f->kind != FdKind::File && f->kind != FdKind::MemFile && f->kind != FdKind::Section)) {
      if (f) f->release();
      ReleaseSRWLockExclusive(&g_vm_lock);
      errno = EBADF;
      return reinterpret_cast<void*>(-1);
    }

    const uint64_t mid_lo = align_up_gran(lo);
    uint64_t mid_hi = align_down_gran(hi);
    LARGE_INTEGER fsize{};
    if (f->kind == FdKind::Section) {
      fsize.QuadPart = static_cast<LONGLONG>(f->file_size);
    } else {
      GetFileSizeEx(f->handle, &fsize);
    }

    auto make_section = [&](DWORD sec_prot) -> HANDLE {
      if (f->kind == FdKind::Section) {
        HANDLE dup = nullptr;
        if (!DuplicateHandle(GetCurrentProcess(), f->handle, GetCurrentProcess(), &dup, 0, FALSE,
                             DUPLICATE_SAME_ACCESS)) {
          return nullptr;
        }
        return dup;
      }
      return CreateFileMappingW(f->handle, nullptr, sec_prot, 0, 0, nullptr);
    };

    auto map_private_slice = [&](uint64_t slo, uint64_t shi) -> bool {
      if (shi <= slo) return true;
      if (!ensure_private_res(slo, shi)) return false;
      if (!decommit_private_range(slo, shi) || !commit_private_range(slo, shi, PAGE_READWRITE)) return false;
      return read_file_at(f->handle, offset + static_cast<int64_t>(slo - lo),
                          reinterpret_cast<void*>(slo), static_cast<size_t>(shi - slo));
    };

    auto map_lazy_file = [&]() -> bool {
      if (mid_hi <= mid_lo) return false;
      HANDLE dup_h = INVALID_HANDLE_VALUE;
      if (!DuplicateHandle(GetCurrentProcess(), f->handle, GetCurrentProcess(), &dup_h, 0, FALSE,
                           DUPLICATE_SAME_ACCESS)) {
        return false;
      }
      size_t idx = prepare_exact_placeholder(mid_lo, mid_hi);
      if (idx == SIZE_MAX) {
        CloseHandle(dup_h);
        return false;
      }
      coalesce_placeholders();
      auto* lf = new LazyFile();
      lf->h = dup_h;
      lazy_add_range(mid_lo, mid_hi, lf, static_cast<uint64_t>(offset) + (mid_lo - lo),
                     prot_to_win(prot));
      bool ok = map_private_slice(lo, mid_lo) && map_private_slice(mid_hi, hi);
      return ok;
    };

    // Demand-paged MAP_PRIVATE | PROT_WRITE for large file segments (e.g. dyld_shared_cache
    // .25/.54/.79.dylddata ~220 MiB/process): keep [mid_lo, mid_hi) as a 0-commit Placeholder
    // and atomically fault in 64 KiB pre-populated private sections via MapViewOfFile3 in VEH!
    if (!is_shared && (prot & kProtWrite) && mid_hi > mid_lo) {
      if (map_lazy_file()) {
        f->release();
        ReleaseSRWLockExclusive(&g_vm_lock);
        if (mid_lo > lo) vm_mprotect(reinterpret_cast<void*>(lo), static_cast<size_t>(mid_lo - lo), prot);
        if (hi > mid_hi) vm_mprotect(reinterpret_cast<void*>(mid_hi), static_cast<size_t>(hi - mid_hi), prot);
        return reinterpret_cast<void*>(lo);
      }
    }

    // Sub-64KiB-tail MAP_SHARED fast path (e.g. 16 KiB IOSurface/memobj or 32 KiB SQLite -shm):
    // when lo and offset are 64 KiB aligned, map the entire shared region zero-copy into the
    // 64 KiB-rounded placeholder [lo, align_up_gran(hi)).
    if (is_shared && (lo & (kGran - 1)) == 0 && (static_cast<uint64_t>(offset) & (kGran - 1)) == 0 &&
        hi > lo && hi != mid_hi) {
      const uint64_t view_hi = align_up_gran(hi);
      const uint64_t need_end = static_cast<uint64_t>(offset) + (view_hi - lo);
      bool size_ok = static_cast<uint64_t>(fsize.QuadPart) >= need_end;
      const bool is_sqlite_shm =
          f->win_path.size() >= 4 &&
          _wcsicmp(f->win_path.c_str() + f->win_path.size() - 4, L"-shm") == 0;
      if (!size_ok && (f->kind == FdKind::MemFile || (is_sqlite_shm && (f->open_flags & 3) == 2))) {
        LARGE_INTEGER li{};
        li.QuadPart = static_cast<LONGLONG>(need_end);
        if (SetFilePointerEx(f->handle, li, nullptr, FILE_BEGIN) && SetEndOfFile(f->handle)) {
          fsize.QuadPart = li.QuadPart;
          size_ok = true;
        }
      }
      const bool exact_eof =
          !size_ok && static_cast<uint64_t>(fsize.QuadPart) >=
                          static_cast<uint64_t>(offset) + (hi - lo);
      if (size_ok || exact_eof) {
        size_t idx = prepare_exact_placeholder(lo, view_hi);
        if (idx != SIZE_MAX) {
          bool can_write_fd = (f->open_flags & 3) != 0;
          DWORD sec_prot = can_write_fd ? PAGE_READWRITE : PAGE_READONLY;
          HANDLE sec = make_section(sec_prot);
          if (sec) {
            DWORD win_prot = prot_to_win(prot);
            SIZE_T view_sz = size_ok ? static_cast<SIZE_T>(view_hi - lo) : 0;
            void* view = g_MapViewOfFile3(
                sec, GetCurrentProcess(), reinterpret_cast<void*>(lo),
                static_cast<ULONG64>(offset), view_sz, MEM_REPLACE_PLACEHOLDER, win_prot, nullptr,
                0);
            if (view) {
              g_spans[idx].kind = SpanKind::MappedView;
              g_spans[idx].section = sec;
              g_spans[idx].shared = true;
              g_spans[idx].file_offset = static_cast<uint64_t>(offset);
              g_spans[idx].logical_hi = hi;
              if (size_ok && view_hi > hi) {
                DWORD oldp = 0;
                VirtualProtect(reinterpret_cast<void*>(hi), static_cast<SIZE_T>(view_hi - hi),
                               PAGE_NOACCESS, &oldp);
              }
              f->release();
              ReleaseSRWLockExclusive(&g_vm_lock);
              return reinterpret_cast<void*>(lo);
            }
            CloseHandle(sec);
          }
        }
      }
    }

    // Zero-copy MapViewOfFile3 for any 64 KiB-aligned middle [mid_lo, mid_hi) whose
    // file offset is also 64 KiB-aligned (maps 99.98% of 5.9 GB dyld_shared_cache and
    // 34.4 MiB icudt zero-copy!). Clamp mid_hi to the 64 KiB-aligned file end so
    // MapViewOfFile3 never fails with err=5/87 on sub-64KiB EOF tails.
    uint64_t view_hi = mid_hi;
    if (view_hi > mid_lo && static_cast<uint64_t>(offset) < static_cast<uint64_t>(fsize.QuadPart)) {
      uint64_t file_end_va = lo + (static_cast<uint64_t>(fsize.QuadPart) - static_cast<uint64_t>(offset));
      if (view_hi > file_end_va) view_hi = align_down_gran(file_end_va);
    }
    bool mapped_mid = false;
    if (view_hi > mid_lo) {
      const uint64_t mid_off = static_cast<uint64_t>(offset) + (mid_lo - lo);
      const bool off_aligned = (mid_off & (kGran - 1)) == 0;
      const bool within_file =
          mid_off < static_cast<uint64_t>(fsize.QuadPart) &&
          (mid_off + (view_hi - mid_lo)) <= static_cast<uint64_t>(fsize.QuadPart);
      if (off_aligned && within_file) {
        size_t idx = prepare_exact_placeholder(mid_lo, view_hi);
        if (idx != SIZE_MAX) {
          bool can_write_fd = (f->open_flags & 3) == 2;  // O_RDWR
          DWORD sec_prot = is_shared ? (can_write_fd ? PAGE_READWRITE : PAGE_READONLY)
                                     : ((prot & kProtWrite) ? PAGE_WRITECOPY : PAGE_READONLY);
          HANDLE sec = make_section(sec_prot);
          if (sec) {
            DWORD req_prot = is_shared
                                 ? (can_write_fd ? prot_to_win(prot) : PAGE_READONLY)
                                 : ((prot & kProtWrite) ? PAGE_WRITECOPY : PAGE_READONLY);
            DWORD win_prot = (req_prot == PAGE_NOACCESS) ? PAGE_READONLY : req_prot;
            void* view = g_MapViewOfFile3(
                sec, GetCurrentProcess(), reinterpret_cast<void*>(mid_lo),
                static_cast<ULONG64>(mid_off), static_cast<SIZE_T>(view_hi - mid_lo),
                MEM_REPLACE_PLACEHOLDER, win_prot, nullptr, 0);
            if (view) {
              if (req_prot == PAGE_NOACCESS) {
                DWORD oldp = 0;
                VirtualProtect(reinterpret_cast<void*>(mid_lo),
                               static_cast<SIZE_T>(view_hi - mid_lo), PAGE_NOACCESS, &oldp);
              }
              g_spans[idx].kind = SpanKind::MappedView;
              g_spans[idx].section = sec;
              g_spans[idx].shared = is_shared;
              g_spans[idx].immutable_file = !is_shared && sec_prot == PAGE_READONLY;
              g_spans[idx].file_offset = mid_off;
              g_spans[idx].logical_hi = 0;
              mid_hi = view_hi;
              mapped_mid = true;
            } else {
              DWORD err = GetLastError();
              fprintf(stderr, "ikernel: win_vm MapViewOfFile3 failed lo=0x%llx hi=0x%llx off=0x%llx shared=%d err=%lu\n",
                      static_cast<unsigned long long>(mid_lo), static_cast<unsigned long long>(mid_hi),
                      static_cast<unsigned long long>(mid_off), is_shared ? 1 : 0,
                      static_cast<unsigned long>(err));
              fflush(stderr);
              CloseHandle(sec);
            }
          }
        } else if (is_shared) {
          fprintf(stderr, "ikernel: win_vm prepare_exact_placeholder failed lo=0x%llx hi=0x%llx\n",
                  static_cast<unsigned long long>(mid_lo), static_cast<unsigned long long>(mid_hi));
          fflush(stderr);
        }
      }
    }

    if (mapped_mid) {
      bool ok = map_private_slice(lo, mid_lo) && map_private_slice(mid_hi, hi);
      f->release();
      ReleaseSRWLockExclusive(&g_vm_lock);
      if (!ok) {
        errno = ENOMEM;
        return reinterpret_cast<void*>(-1);
      }
      if (mid_lo > lo) vm_mprotect(reinterpret_cast<void*>(lo), static_cast<size_t>(mid_lo - lo), prot);
      if (hi > mid_hi) vm_mprotect(reinterpret_cast<void*>(mid_hi), static_cast<size_t>(hi - mid_hi), prot);
      return reinterpret_cast<void*>(lo);
    }

    // Sub-64KiB or unaligned-offset MAP_PRIVATE fallback (e.g. dyld_shared_cache 16 KiB-aligned
    // subcache segments): keep [mid_lo, mid_hi) as a 0-commit Placeholder and atomically fault in
    // 64 KiB pre-populated private sections via MapViewOfFile3 so there is ZERO commit waste and
    // ZERO concurrent read/write race window!
    if (!is_shared && mid_hi > mid_lo) {
      if (map_lazy_file()) {
        f->release();
        ReleaseSRWLockExclusive(&g_vm_lock);
        if (mid_lo > lo) vm_mprotect(reinterpret_cast<void*>(lo), static_cast<size_t>(mid_lo - lo), prot);
        if (hi > mid_hi) vm_mprotect(reinterpret_cast<void*>(mid_hi), static_cast<size_t>(hi - mid_hi), prot);
        return reinterpret_cast<void*>(lo);
      }
    }

    if (!map_private_slice(lo, hi)) {
      DWORD err = GetLastError();
      f->release();
      ReleaseSRWLockExclusive(&g_vm_lock);
      errno = win_err_to_errno(err);
      return reinterpret_cast<void*>(-1);
    }
    f->release();
    ReleaseSRWLockExclusive(&g_vm_lock);
    vm_mprotect(reinterpret_cast<void*>(lo), static_cast<size_t>(hi - lo), prot);
    return reinterpret_cast<void*>(lo);
  }

  // Subcase 2c: Anonymous private/shared mapping inside guest arena.
  lazy_erase_range(lo, hi);
  if (!ensure_private_res(lo, hi)) {
    ReleaseSRWLockExclusive(&g_vm_lock);
    errno = ENOMEM;
    return reinterpret_cast<void*>(-1);
  }
  // Demand-commit large anonymous regions (>= 256 KiB: 8 MiB guest stacks, 4 MiB malloc arenas)
  // via VEH so untouched pages incur zero Windows commit charge.
  if ((hi - lo) >= 256 * 1024) {
    if (!decommit_private_range(lo, hi)) {
      DWORD err = GetLastError();
      ReleaseSRWLockExclusive(&g_vm_lock);
      errno = win_err_to_errno(err);
      return reinterpret_cast<void*>(-1);
    }
    lazy_add_range(lo, hi, nullptr, 0, prot_to_win(prot));
    ReleaseSRWLockExclusive(&g_vm_lock);
    return reinterpret_cast<void*>(lo);
  }
  // MAP_FIXED replaces guest pages. MEM_COMMIT alone preserves old contents
  // and protection when replacing an already committed allocation.
  if (!decommit_private_range(lo, hi) || !commit_private_range(lo, hi, prot_to_win(prot))) {
    DWORD err = GetLastError();
    ReleaseSRWLockExclusive(&g_vm_lock);
    errno = win_err_to_errno(err);
    return reinterpret_cast<void*>(-1);
  }
  ReleaseSRWLockExclusive(&g_vm_lock);
  return reinterpret_cast<void*>(lo);
}

int vm_munmap(void* addr, size_t len) {
  if (!addr || len == 0) {
    errno = EINVAL;
    return -1;
  }
  const uint64_t lo = align_down_page(reinterpret_cast<uint64_t>(addr));
  const uint64_t hi = align_up_page(reinterpret_cast<uint64_t>(addr) + len);
  if (!in_arena(lo, hi - lo)) {
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<void*>(lo), &mbi, sizeof(mbi)) == 0) return 0;
    if (mbi.Type == MEM_MAPPED) {
      if (reinterpret_cast<uint64_t>(mbi.AllocationBase) == lo) {
        UnmapViewOfFile(reinterpret_cast<void*>(lo));
      }
      return 0;
    }
    // Check if unmapping the entire private VirtualAlloc allocation or only a sub-slice
    // (e.g. signals.cpp trimming prefix/suffix of an over-allocated aligned ThreadHost block).
    uint64_t alloc_base = reinterpret_cast<uint64_t>(mbi.AllocationBase);
    uint64_t alloc_end = alloc_base;
    while (true) {
      MEMORY_BASIC_INFORMATION cur{};
      if (VirtualQuery(reinterpret_cast<void*>(alloc_end), &cur, sizeof(cur)) == 0) break;
      if (reinterpret_cast<uint64_t>(cur.AllocationBase) != alloc_base || cur.RegionSize == 0) break;
      alloc_end += cur.RegionSize;
    }
    if (lo <= alloc_base && hi >= alloc_end) {
      VirtualFree(reinterpret_cast<void*>(alloc_base), 0, MEM_RELEASE);
    } else {
      // Partial trim: decommit only [lo, hi) so the kept sub-region stays valid!
      VirtualFree(reinterpret_cast<void*>(lo), static_cast<SIZE_T>(hi - lo), MEM_DECOMMIT);
    }
    return 0;
  }
  void* r = vm_mmap(reinterpret_cast<void*>(lo), static_cast<size_t>(hi - lo), kProtNone,
                    kMapPrivate | kMapAnon | kMapFixed, -1, 0);
  return r == reinterpret_cast<void*>(-1) ? -1 : 0;
}

int vm_mprotect(void* addr, size_t len, int prot) {
  if (len == 0) return 0;
  const uint64_t lo = align_down_page(reinterpret_cast<uint64_t>(addr));
  const uint64_t hi = align_up_page(reinterpret_cast<uint64_t>(addr) + len);
  DWORD wp = prot_to_win(prot);
  if (in_arena(lo, hi - lo)) {
    lazy_update_prot(lo, hi, wp);
  }
  uint64_t cur = lo;
  while (cur < hi) {
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<void*>(cur), &mbi, sizeof(mbi)) == 0) {
      errno = ENOMEM;
      return -1;
    }
    uint64_t seg_end = std::min<uint64_t>(
        hi, reinterpret_cast<uint64_t>(mbi.BaseAddress) + mbi.RegionSize);
    DWORD oldp = 0;
    if (mbi.State == MEM_COMMIT) {
      if (!VirtualProtect(reinterpret_cast<void*>(cur), static_cast<SIZE_T>(seg_end - cur), wp,
                          &oldp)) {
        // Handle PAGE_WRITECOPY promotion when mprotect enables write on a private file view.
        if (wp == PAGE_READWRITE &&
            VirtualProtect(reinterpret_cast<void*>(cur), static_cast<SIZE_T>(seg_end - cur),
                           PAGE_WRITECOPY, &oldp)) {
          // ok
        } else {
          errno = win_err_to_errno(GetLastError());
          return -1;
        }
      }
    } else if (mbi.State == MEM_RESERVE && prot != kProtNone) {
      // Split at LazyRange boundaries so we never zero-commit a demand-paged file/anon LazyRange!
      bool is_lazy = false;
      if (in_arena(cur, seg_end - cur)) {
        AcquireSRWLockShared(&g_lazy_lock);
        auto it = std::upper_bound(g_lazy_ranges.begin(), g_lazy_ranges.end(), cur,
                                   [](uint64_t a, const LazyRange& r) { return a < r.hi; });
        if (it != g_lazy_ranges.end()) {
          if (it->lo <= cur) {
            is_lazy = true;
            seg_end = std::min(seg_end, it->hi);
          } else if (it->lo < seg_end) {
            seg_end = it->lo;
          }
        }
        ReleaseSRWLockShared(&g_lazy_lock);
      }
      if (!is_lazy) {
        if (in_arena(cur, seg_end - cur)) {
          // A PROT_NONE anonymous mapping in the arena leaves SpanKind::Placeholder
          // (MEM_RESERVE_PLACEHOLDER), which VirtualAlloc(MEM_COMMIT) rejects with
          // ERROR_INVALID_ADDRESS unless promoted to PrivateRes via ensure_private_res().
          // Large promotions (e.g. >256 KiB) stay demand-paged via LazyRange to avoid
          // eagerly burning commit charge; small promotions (e.g. OpenUSD Sdf_Pool pages)
          // commit directly.
          constexpr uint64_t kEagerMprotectLimit = 256 * 1024;
          if (seg_end - cur > kEagerMprotectLimit) {
            lazy_add_range(cur, seg_end, nullptr, 0, wp);
          } else {
            AcquireSRWLockExclusive(&g_vm_lock);
            bool ok = ensure_private_res(cur, seg_end) && commit_private_range(cur, seg_end, wp);
            DWORD err = ok ? 0 : GetLastError();
            ReleaseSRWLockExclusive(&g_vm_lock);
            if (!ok) {
              errno = win_err_to_errno(err);
              return -1;
            }
          }
        } else if (!VirtualAlloc(reinterpret_cast<void*>(cur), static_cast<SIZE_T>(seg_end - cur),
                                 MEM_COMMIT, wp)) {
          errno = win_err_to_errno(GetLastError());
          return -1;
        }
      }
    }
    cur = seg_end;
  }
  return 0;
}

int vm_madvise(void* addr, size_t len, int advice) {
  resolve_vm_apis();
  if (len == 0) return 0;
  // The shared allocator relies on successful MADV_REMOVE guaranteeing
  // zeroes when the block is reused. DiscardVirtualMemory cannot punch
  // shared sections. Let the allocator zero the reused bytes itself.
  if (advice == kMadvRemove) {
    errno = EINVAL;
    return -1;
  }
  if (advice == kMadvDontNeed || advice == kMadvFree) {
    if (g_DiscardVirtualMemory) {
      g_DiscardVirtualMemory(addr, len);
    } else {
      VirtualAlloc(addr, len, MEM_RESET, PAGE_READWRITE);
    }
  }
  return 0;
}

void* vm_mremap(void* old_addr, size_t old_size, size_t new_size, int flags, void* new_addr) {
  // Used by ikernel vm::write_code / memobj staging: copy into new mapping and unmap old.
  constexpr int kMremapFixed = 2;
  // Linux mremap(old, 0, len, MAYMOVE|FIXED, dst) creates another view
  // of a shared mapping. Keep both addresses live on the same section.
  if (old_size == 0) {
    const uint64_t src = reinterpret_cast<uint64_t>(old_addr);
    const uint64_t dst = reinterpret_cast<uint64_t>(new_addr);
    const uint64_t len = align_up_page(new_size);
    auto fail = []() -> void* { errno = EINVAL; return reinterpret_cast<void*>(-1); };
    if ((flags & 3) != 3 || !len || len < new_size || !in_arena(src, len) ||
        !in_arena(dst, len) || ((src | dst) & (kGran - 1)) ||
        (src < dst + len && dst < src + len)) return fail();
    AcquireSRWLockExclusive(&g_vm_lock);
    struct Unlock { ~Unlock() { ReleaseSRWLockExclusive(&g_vm_lock); } } unlock;
    auto it = std::upper_bound(g_spans.begin(), g_spans.end(), src,
                               [](uint64_t a, const VmSpan& s) { return a < s.hi; });
    if (it == g_spans.end() || it->lo > src || !it->shared || !it->section ||
        src + len > (it->logical_hi ? it->logical_hi : it->hi)) return fail();
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQuery(old_addr, &mbi, sizeof mbi) || mbi.State != MEM_COMMIT ||
        mbi.RegionSize < len || !(win_to_prot(mbi.Protect) & kProtRead)) return fail();
    const uint64_t off = it->file_offset + src - it->lo;
    const uint64_t end = align_up_gran(dst + len);
    if (off % kGran || src + end - dst > it->hi) return fail();
    HANDLE section = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), it->section, GetCurrentProcess(),
                         &section, 0, FALSE, DUPLICATE_SAME_ACCESS)) return fail();
    const size_t idx = prepare_exact_placeholder(dst, end);
    if (idx == SIZE_MAX || !g_MapViewOfFile3(section, GetCurrentProcess(), new_addr, off,
          end - dst, MEM_REPLACE_PLACEHOLDER, mbi.Protect, nullptr, 0)) {
      CloseHandle(section);
      return fail();
    }
    lazy_erase_range(dst, end);
    auto& view = g_spans[idx];
    view.kind = SpanKind::MappedView;
    view.shared = true;
    view.section = section;
    view.file_offset = off;
    view.logical_hi = dst + len;
    if (view.logical_hi < end) {
      DWORD old = 0;
      VirtualProtect(reinterpret_cast<void*>(view.logical_hi), end - view.logical_hi, PAGE_NOACCESS, &old);
    }
    return new_addr;
  }
  int mflags = kMapPrivate | kMapAnon | ((flags & kMremapFixed) ? kMapFixed : 0);
  void* dst = vm_mmap((flags & kMremapFixed) ? new_addr : nullptr, new_size,
                      kProtRead | kProtWrite, mflags, -1, 0);
  if (dst == reinterpret_cast<void*>(-1)) return dst;
  if (old_addr && old_size > 0) {
    memcpy(dst, old_addr, std::min(old_size, new_size));
    vm_munmap(old_addr, old_size);
  }
  return dst;
}

bool vm_query_region(uint64_t at, VmRegionInfo* out) {
  if (!out) return false;
  uint64_t cur = at;
  uint64_t limit = g_arena_host_hi > g_arena_host_lo ? g_arena_host_hi : 0x00007FFFFFFFFFFFull;
  while (cur < limit) {
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<void*>(cur), &mbi, sizeof(mbi)) == 0) return false;
    uint64_t base = reinterpret_cast<uint64_t>(mbi.BaseAddress);
    uint64_t end = base + mbi.RegionSize;
    if (end <= cur) return false;
    if (mbi.State == MEM_COMMIT && (mbi.Protect & 0xFF) != PAGE_NOACCESS) {
      out->lo = base;
      out->hi = end;
      out->offset = 0;
      out->prot = win_to_prot(mbi.Protect);
      bool is_sh = (mbi.Type == MEM_MAPPED);
      if (in_arena(base, end - base)) {
        AcquireSRWLockShared(&g_vm_lock);
        auto sit = std::upper_bound(g_spans.begin(), g_spans.end(), base,
                                    [](uint64_t a, const VmSpan& s) { return a < s.hi; });
        if (sit != g_spans.end() && sit->lo <= base) {
          is_sh = (sit->kind == SpanKind::MappedView && sit->shared);
        }
        ReleaseSRWLockShared(&g_vm_lock);
      }
      out->shared = is_sh;
      out->file_backed = (mbi.Type == MEM_MAPPED || mbi.Type == MEM_IMAGE);
      return true;
    }
    if (mbi.State == MEM_RESERVE) {
      AcquireSRWLockShared(&g_lazy_lock);
      auto it = std::upper_bound(g_lazy_ranges.begin(), g_lazy_ranges.end(), cur,
                                 [](uint64_t a, const LazyRange& r) { return a < r.hi; });
      while (it != g_lazy_ranges.end() && it->lo < end && it->win_prot == PAGE_NOACCESS) ++it;
      if (it != g_lazy_ranges.end() && it->lo < end) {
        out->lo = std::max(cur, it->lo);
        out->hi = std::min(end, it->hi);
        out->offset = it->file ? it->file_off + (out->lo - it->lo) : 0;
        out->prot = win_to_prot(it->win_prot);
        out->shared = false;
        out->file_backed = (it->file != nullptr);
        ReleaseSRWLockShared(&g_lazy_lock);
        return true;
      }
      ReleaseSRWLockShared(&g_lazy_lock);
    }
    cur = end;
  }
  return false;
}

namespace {

struct CowRange {
  uint64_t lo;
  uint64_t hi;
  DWORD old_prot;
};

struct CowDirtyPage {
  uint64_t addr;
  uint8_t data[4096];
};

std::atomic<bool> g_vfork_cow_active{false};
std::vector<CowRange> g_vfork_cow_ranges;
std::vector<CowDirtyPage> g_vfork_cow_dirty;

}  // namespace

bool vm_try_lazy_fault(uint64_t fault_addr, bool is_write) {
  if (g_arena_host_hi <= g_arena_host_lo || fault_addr < g_arena_host_lo ||
      fault_addr >= g_arena_host_hi) {
    return false;
  }

  // Phase 1: fast shared lookup to decide file-backed (atomic 64 KiB section) vs anonymous.
  LazyFile* lf = nullptr;
  uint64_t file_off = 0;
  uint64_t glo = align_down_gran(fault_addr);
  uint64_t ghi = glo + kGran;
  {
    AcquireSRWLockShared(&g_lazy_lock);
    auto it = std::upper_bound(g_lazy_ranges.begin(), g_lazy_ranges.end(), fault_addr,
                               [](uint64_t a, const LazyRange& r) { return a < r.hi; });
    if (it == g_lazy_ranges.end() || it->lo > fault_addr || it->win_prot == PAGE_NOACCESS ||
        (is_write && it->win_prot == PAGE_READONLY)) {
      ReleaseSRWLockShared(&g_lazy_lock);
      return false;
    }
    if (it->file) {
      lf = it->file;
      lf->retain();
      file_off = it->file_off + (glo - it->lo);
    }
    ReleaseSRWLockShared(&g_lazy_lock);
  }

  if (lf) {
    // File-backed lazy fault: pre-populate a brand-new private 64 KiB anonymous section BEFORE
    // mapping it into the guest address space via MapViewOfFile3(MEM_REPLACE_PLACEHOLDER).
    // This makes the transition from unmapped -> populated 100% atomic (0 ns race window!),
    // preventing concurrent threads from ever observing zero-filled bytes or having live locks
    // overwritten by memcpy!
    HANDLE sec = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0,
                                    static_cast<DWORD>(kGran), nullptr);
    if (!sec) {
      lf->release();
      return false;
    }
    void* staging = MapViewOfFile(sec, FILE_MAP_WRITE, 0, 0, kGran);
    if (!staging) {
      CloseHandle(sec);
      lf->release();
      return false;
    }
    bool rd_ok = read_file_at(lf->h, static_cast<int64_t>(file_off), staging, kGran);
    UnmapViewOfFile(staging);
    lf->release();
    if (!rd_ok) {
      CloseHandle(sec);
      return false;
    }

    // Lock order matches vm_mmap: g_vm_lock -> g_lazy_lock (zero deadlock).
    AcquireSRWLockExclusive(&g_vm_lock);
    AcquireSRWLockExclusive(&g_lazy_lock);
    auto it = std::upper_bound(g_lazy_ranges.begin(), g_lazy_ranges.end(), fault_addr,
                               [](uint64_t a, const LazyRange& r) { return a < r.hi; });
    if (it == g_lazy_ranges.end() || it->lo > fault_addr || !it->file ||
        it->win_prot == PAGE_NOACCESS || (is_write && it->win_prot == PAGE_READONLY)) {
      ReleaseSRWLockExclusive(&g_lazy_lock);
      ReleaseSRWLockExclusive(&g_vm_lock);
      CloseHandle(sec);
      return false;
    }
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<void*>(fault_addr & ~4095ull), &mbi, sizeof(mbi)) == 0) {
      ReleaseSRWLockExclusive(&g_lazy_lock);
      ReleaseSRWLockExclusive(&g_vm_lock);
      CloseHandle(sec);
      return false;
    }
    if (mbi.State == MEM_COMMIT) {
      DWORD p = mbi.Protect & 0xFF;
      bool ok = (p != PAGE_NOACCESS) && (!is_write || p == PAGE_READWRITE || p == PAGE_WRITECOPY);
      ReleaseSRWLockExclusive(&g_lazy_lock);
      ReleaseSRWLockExclusive(&g_vm_lock);
      CloseHandle(sec);
      return ok;
    }
    // Collect per-subrange protections overlapping [glo, ghi) so a 64 KiB chunk split across
    // different mprotect() permissions (e.g. __DATA_CONST RO + __DATA RW) gets exact protections
    // AND retains PAGE_READWRITE max view protection for future mprotect() calls.
    struct SubProt { uint64_t lo, hi; DWORD prot; };
    SubProt subs[16];
    int nsubs = 0;
    for (auto sit = it; sit != g_lazy_ranges.end() && sit->lo < ghi && nsubs < 16; ++sit) {
      if (sit->hi <= glo) continue;
      subs[nsubs++] = {std::max(glo, sit->lo), std::min(ghi, sit->hi), sit->win_prot};
    }
    // Also check entries before `it` that might overlap [glo, fault_addr).
    for (auto bit = it; bit != g_lazy_ranges.begin() && nsubs < 16;) {
      --bit;
      if (bit->hi <= glo) break;
      subs[nsubs++] = {std::max(glo, bit->lo), std::min(ghi, bit->hi), bit->win_prot};
    }
    DWORD target_prot = it->win_prot;
    ReleaseSRWLockExclusive(&g_lazy_lock);

    size_t idx = prepare_exact_placeholder(glo, ghi);
    if (idx == SIZE_MAX) {
      ReleaseSRWLockExclusive(&g_vm_lock);
      CloseHandle(sec);
      return false;
    }
    void* view = g_MapViewOfFile3(sec, GetCurrentProcess(), reinterpret_cast<void*>(glo), 0, kGran,
                                  MEM_REPLACE_PLACEHOLDER, PAGE_READWRITE, nullptr, 0);
    if (!view) {
      ReleaseSRWLockExclusive(&g_vm_lock);
      CloseHandle(sec);
      return false;
    }
    for (int k = 0; k < nsubs; ++k) {
      if (subs[k].prot != PAGE_READWRITE && subs[k].hi > subs[k].lo) {
        DWORD oldp = 0;
        VirtualProtect(reinterpret_cast<void*>(subs[k].lo),
                       static_cast<SIZE_T>(subs[k].hi - subs[k].lo), subs[k].prot, &oldp);
      }
    }
    g_spans[idx].kind = SpanKind::MappedView;
    g_spans[idx].section = sec;
    g_spans[idx].shared = false;  // private per-process demand-faulted section!
    g_spans[idx].file_offset = 0;
    g_spans[idx].logical_hi = 0;
    if (g_vfork_cow_active.load(std::memory_order_acquire) && target_prot == PAGE_READWRITE) {
      for (uint64_t p = glo; p < ghi; p += 4096) {
        CowDirtyPage dp;
        dp.addr = p;
        memcpy(dp.data, reinterpret_cast<const void*>(p), 4096);
        g_vfork_cow_dirty.push_back(dp);
      }
    }
    ReleaseSRWLockExclusive(&g_vm_lock);
    return true;
  }

  // Anonymous lazy fault: lock order g_vm_lock -> g_lazy_lock so we can convert any
  // Placeholder span (left behind when an adjacent mmap split a coalesced PrivateRes) back to
  // PrivateRes via ensure_private_res() before VirtualAlloc(MEM_COMMIT).
  AcquireSRWLockExclusive(&g_vm_lock);
  AcquireSRWLockExclusive(&g_lazy_lock);
  auto it = std::upper_bound(g_lazy_ranges.begin(), g_lazy_ranges.end(), fault_addr,
                             [](uint64_t a, const LazyRange& r) { return a < r.hi; });
  if (it == g_lazy_ranges.end() || it->lo > fault_addr || it->file ||
      it->win_prot == PAGE_NOACCESS || (is_write && it->win_prot == PAGE_READONLY)) {
    ReleaseSRWLockExclusive(&g_lazy_lock);
    ReleaseSRWLockExclusive(&g_vm_lock);
    return false;
  }
  constexpr uint64_t kGuestPage = 0x4000;
  uint64_t plo = std::max(it->lo, fault_addr & ~(kGuestPage - 1));
  uint64_t phi = std::min(it->hi, (fault_addr & ~(kGuestPage - 1)) + kGuestPage);
  if (phi <= plo) {
    ReleaseSRWLockExclusive(&g_lazy_lock);
    ReleaseSRWLockExclusive(&g_vm_lock);
    return false;
  }
  MEMORY_BASIC_INFORMATION mbi{};
  if (VirtualQuery(reinterpret_cast<void*>(fault_addr & ~4095ull), &mbi, sizeof(mbi)) == 0) {
    ReleaseSRWLockExclusive(&g_lazy_lock);
    ReleaseSRWLockExclusive(&g_vm_lock);
    return false;
  }
  if (mbi.State == MEM_COMMIT) {
    DWORD p = mbi.Protect & 0xFF;
    bool ok = (p != PAGE_NOACCESS) && (!is_write || p == PAGE_READWRITE || p == PAGE_WRITECOPY);
    ReleaseSRWLockExclusive(&g_lazy_lock);
    ReleaseSRWLockExclusive(&g_vm_lock);
    return ok;
  }
  if (mbi.State != MEM_RESERVE) {
    ReleaseSRWLockExclusive(&g_lazy_lock);
    ReleaseSRWLockExclusive(&g_vm_lock);
    return false;
  }
  uint64_t mbi_lo = reinterpret_cast<uint64_t>(mbi.BaseAddress);
  uint64_t mbi_hi = mbi_lo + mbi.RegionSize;
  plo = std::max(plo, mbi_lo);
  phi = std::min(phi, mbi_hi);
  if (phi <= plo) {
    ReleaseSRWLockExclusive(&g_lazy_lock);
    ReleaseSRWLockExclusive(&g_vm_lock);
    return false;
  }
  DWORD anon_prot = it->win_prot;
  if (!ensure_private_res(plo, phi) || !commit_private_range(plo, phi, anon_prot)) {
    ReleaseSRWLockExclusive(&g_lazy_lock);
    ReleaseSRWLockExclusive(&g_vm_lock);
    return false;
  }
  if (g_vfork_cow_active.load(std::memory_order_acquire) && anon_prot == PAGE_READWRITE) {
    for (uint64_t p = plo; p < phi; p += 4096) {
      CowDirtyPage dp;
      dp.addr = p;
      memcpy(dp.data, reinterpret_cast<const void*>(p), 4096);
      g_vfork_cow_dirty.push_back(dp);
    }
  }
  ReleaseSRWLockExclusive(&g_lazy_lock);
  ReleaseSRWLockExclusive(&g_vm_lock);
  return true;
}

void vm_ensure_faulted(const void* addr, size_t len, bool is_write) {
  if (!addr || len == 0 || g_arena_host_hi <= g_arena_host_lo) return;
  uint64_t lo = reinterpret_cast<uint64_t>(addr);
  if (lo < g_arena_host_lo || lo >= g_arena_host_hi) return;
  uint64_t hi = lo + std::min<uint64_t>(len, g_arena_host_hi - lo);

  // Fast path: check if [lo, hi) overlaps any LazyRange.
  bool has_lazy = false;
  AcquireSRWLockShared(&g_lazy_lock);
  auto it = std::upper_bound(g_lazy_ranges.begin(), g_lazy_ranges.end(), lo,
                             [](uint64_t a, const LazyRange& r) { return a < r.hi; });
  if (it != g_lazy_ranges.end() && it->lo < hi) has_lazy = true;
  ReleaseSRWLockShared(&g_lazy_lock);

  if (has_lazy) {
    constexpr uint64_t kGuestPage = 0x4000;
    for (uint64_t p = lo & ~(kGuestPage - 1); p < hi; p += kGuestPage) {
      vm_try_lazy_fault(p, is_write);
    }
  }
  if (is_write && g_vfork_cow_active.load(std::memory_order_acquire)) {
    for (uint64_t p = lo & ~4095ull; p < hi; p += 4096) {
      vm_vfork_cow_on_write_fault(p);
    }
  }
}

int vm_memfd_create(const char* name, unsigned int flags) {
  // Back memfd by an auto-deleted temporary file so ReadFile/WriteFile/ftruncate/CreateFileMappingW
  // all work seamlessly at arbitrary sizes!
  wchar_t tmp_dir[MAX_PATH];
  DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
  if (n == 0 || n >= MAX_PATH) {
    errno = EIO;
    return -1;
  }
  static std::atomic<uint64_t> seq{1};
  wchar_t fname[MAX_PATH + 64];
  _snwprintf(fname, MAX_PATH + 64, L"%lsidroid_memfd_%lu_%llu.tmp", tmp_dir,
             static_cast<unsigned long>(GetCurrentProcessId()),
             static_cast<unsigned long long>(seq.fetch_add(1, std::memory_order_relaxed)));
  (void)name;
  HANDLE h = CreateFileW(
      fname, GENERIC_READ | GENERIC_WRITE,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, CREATE_ALWAYS,
      FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
  if (h == INVALID_HANDLE_VALUE) {
    errno = win_err_to_errno(GetLastError());
    return -1;
  }
  auto* obj = new FdObj();
  obj->kind = FdKind::MemFile;
  obj->handle = h;
  obj->open_flags = 2 /*O_RDWR*/;
  obj->win_path = fname;
  int fd = fd_install(obj, 0, (flags & 1) != 0);
  if (fd < 0) obj->release();
  return fd;
}

void vm_vfork_cow_begin() {
  g_vfork_cow_ranges.clear();
  g_vfork_cow_dirty.clear();
  g_vfork_cow_dirty.reserve(256);
  AcquireSRWLockShared(&g_vm_lock);
  for (const auto& s : g_spans) {
    if (s.kind == SpanKind::Placeholder) continue;
    if (s.kind == SpanKind::MappedView && s.shared) continue;
    uint64_t cur = s.lo;
    while (cur < s.hi) {
      MEMORY_BASIC_INFORMATION mbi{};
      if (VirtualQuery(reinterpret_cast<void*>(cur), &mbi, sizeof(mbi)) == 0) break;
      uint64_t end =
          std::min<uint64_t>(s.hi, reinterpret_cast<uint64_t>(mbi.BaseAddress) + mbi.RegionSize);
      if (end <= cur) break;
      DWORD p = mbi.Protect & 0xFF;
      if (mbi.State == MEM_COMMIT && (p == PAGE_READWRITE || p == PAGE_WRITECOPY)) {
        DWORD oldp = 0;
        if (VirtualProtect(reinterpret_cast<void*>(cur), static_cast<SIZE_T>(end - cur),
                           PAGE_READONLY, &oldp)) {
          g_vfork_cow_ranges.push_back({cur, end, p});
        }
      }
      cur = end;
    }
  }
  ReleaseSRWLockShared(&g_vm_lock);
  g_vfork_cow_active.store(true, std::memory_order_release);
}

bool vm_vfork_cow_on_write_fault(uint64_t fault_addr) {
  if (!g_vfork_cow_active.load(std::memory_order_acquire)) return false;
  uint64_t page = fault_addr & ~4095ull;
  for (const auto& r : g_vfork_cow_ranges) {
    if (page >= r.lo && page < r.hi) {
      CowDirtyPage dp;
      dp.addr = page;
      memcpy(dp.data, reinterpret_cast<const void*>(page), 4096);
      DWORD oldp = 0;
      if (!VirtualProtect(reinterpret_cast<void*>(page), 4096, r.old_prot, &oldp)) {
        if (!VirtualProtect(reinterpret_cast<void*>(page), 4096, PAGE_READWRITE, &oldp)) {
          return false;
        }
      }
      g_vfork_cow_dirty.push_back(dp);
      return true;
    }
  }
  return false;
}

void vm_vfork_cow_restore() {
  g_vfork_cow_active.store(false, std::memory_order_release);
  for (const auto& dp : g_vfork_cow_dirty) {
    memcpy(reinterpret_cast<void*>(dp.addr), dp.data, 4096);
  }
  for (const auto& r : g_vfork_cow_ranges) {
    DWORD oldp = 0;
    VirtualProtect(reinterpret_cast<void*>(r.lo), static_cast<SIZE_T>(r.hi - r.lo), r.old_prot,
                   &oldp);
  }
  g_vfork_cow_dirty.clear();
  g_vfork_cow_ranges.clear();
}

}  // namespace idroid::win

#endif  // _WIN32
