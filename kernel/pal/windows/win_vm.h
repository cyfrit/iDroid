// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#if defined(_WIN32)

#include <cstddef>
#include <cstdint>

namespace idroid::win {

// Reserves the contiguous guest address space [guest_lo, guest_hi) using Win10+
// VirtualAlloc2(MEM_RESERVE | MEM_RESERVE_PLACEHOLDER). Tries exact identity
// placement at `guest_lo` first (guest_base == 0), falling back to OS-chosen base.
bool vm_reserve_arena(uint64_t guest_lo, uint64_t guest_hi, uintptr_t* out_guest_base);
void vm_for_each_host_hole(void (*fn)(uint64_t lo, uint64_t len));

// POSIX-compatible mmap/munmap/mprotect/madvise/mremap over both the guest arena
// and regular host memory.
void* vm_mmap(void* addr, size_t len, int prot, int flags, int fd, int64_t offset);
int vm_munmap(void* addr, size_t len);
int vm_mprotect(void* addr, size_t len, int prot);
int vm_madvise(void* addr, size_t len, int advice);
void* vm_mremap(void* old_addr, size_t old_size, size_t new_size, int flags, void* new_addr);

// Query first mapped host region ending strictly above `at` (replaces /proc/self/maps).
struct VmRegionInfo {
  uint64_t lo;
  uint64_t hi;
  uint64_t offset;
  int prot;
  bool shared;
  bool file_backed;
};
bool vm_query_region(uint64_t at, VmRegionInfo* out);

// Creates an anonymous pagefile-backed memory fd (replaces Linux memfd_create).
int vm_memfd_create(const char* name, unsigned int flags);

// Copy-on-Write guest writable-page snapshot for Windows emulated fork()+execve()/_exit().
// Protects writable guest pages read-only during child execution, snapshots each dirtied
// 4 KiB page on first write fault in VEH, and restores all original bytes on parent resume.
void vm_vfork_cow_begin();
bool vm_vfork_cow_on_write_fault(uint64_t fault_addr);
void vm_vfork_cow_restore();

// VEH demand-commit handler for lazy MAP_PRIVATE writable files (dyld_shared_cache .dylddata)
// and large anonymous regions (guest stacks, malloc arenas), eliminating upfront Windows commit charge.
bool vm_try_lazy_fault(uint64_t fault_addr, bool is_write);

// Ensures any demand-paged LazyRange (or vfork CoW) pages in [addr, addr+len) are committed
// before passing the guest buffer to a Windows kernel I/O syscall (ReadFile/WriteFile/recv/send).
void vm_ensure_faulted(const void* addr, size_t len, bool is_write);

}  // namespace idroid::win

#endif  // _WIN32
