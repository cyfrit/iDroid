// SPDX-License-Identifier: GPL-3.0-or-later

// A memory entry carries a protection: mapping it with more than that (current or maximum)
// is refused. Chromium's shared memory (platform_shared_memory_region_mac.cc) makes a
// read-only entry from a mapping of a writable one and CHECKs that mapping it writable
// fails with KERN_INVALID_RIGHT; every Electron app ends at launch if it does not.
#include "abi.h"
#include <TargetConditionals.h>
#include <errno.h>
#include <mach/mach.h>
#include <stdio.h>
#include <string.h>
#if TARGET_OS_OSX
#include <mach/mach_vm.h>
#else
// <mach/mach_vm.h> is not in the iOS SDK; the calls are in libSystem (tests/guest/mementry.c).
kern_return_t mach_vm_map(vm_map_t, mach_vm_address_t*, mach_vm_size_t, mach_vm_offset_t mask, int flags,
                          mem_entry_name_port_t, memory_object_offset_t offset, boolean_t copy, vm_prot_t cur,
                          vm_prot_t max, vm_inherit_t);
kern_return_t mach_vm_deallocate(vm_map_t, mach_vm_address_t, mach_vm_size_t);
#endif

static kern_return_t map(mach_port_t entry, vm_prot_t cur, vm_prot_t max, mach_vm_address_t* at) {
  *at = 0;
  return mach_vm_map(mach_task_self(), at, 0x4000, 0, VM_FLAGS_ANYWHERE, entry, 0, FALSE, cur, max,
                     VM_INHERIT_NONE);
}

static void try_map(const char* key, mach_port_t entry, vm_prot_t cur, vm_prot_t max) {
  mach_vm_address_t at;
  kern_return_t kr = map(entry, cur, max, &at);
  REC(key, "%d", kr);
  if (!kr) mach_vm_deallocate(mach_task_self(), at, 0x4000);
}

// What a mapping of the entry with these protections lets a process do: a child reads it,
// and another writes it, and each records whether that faulted (the signal is left out: XNU
// and Linux need not name a protection fault alike).
static void access_of(const char* key, mach_port_t entry, vm_prot_t cur, vm_prot_t max) {
  mach_vm_address_t at = 0;
  // Inherited by the children that try it (map() inherits nothing).
  kern_return_t kr = mach_vm_map(mach_task_self(), &at, 0x4000, 0, VM_FLAGS_ANYWHERE, entry, 0, FALSE, cur, max,
                                 VM_INHERIT_SHARE);
  if (kr) {
    REC(key, "kr=%d", kr);
    return;
  }
  // What each child did: "ok" (it read or wrote and exited), "faults" (a signal ended it),
  // or, where no child ran or none could be waited for, "no child", so that a probe that
  // never ran cannot pass for access (as abi_child in abi.h records it).
  char outcome[2][16];
  for (int write = 0; write < 2; write++) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
      if (write) *(volatile char*)at = 1;
      else (void)*(volatile char*)at;
      _exit(0);
    }
    int st = 0;
    pid_t w = -1;
    if (pid > 0) {
      do w = waitpid(pid, &st, 0);
      while (w < 0 && errno == EINTR);
    }
    if (pid < 0 || w != pid) snprintf(outcome[write], sizeof outcome[write], "no child");
    else if (WIFSIGNALED(st)) snprintf(outcome[write], sizeof outcome[write], "faults");
    else if (WIFEXITED(st) && WEXITSTATUS(st) == 0) snprintf(outcome[write], sizeof outcome[write], "ok");
    else snprintf(outcome[write], sizeof outcome[write], "exit %d", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
  }
  REC(key, "kr=0 read %s write %s", outcome[0], outcome[1]);
  mach_vm_deallocate(mach_task_self(), at, 0x4000);
}

int main(void) {
  const mach_port_t task = mach_task_self();
  memory_object_size_t size = 0x4000;
  mach_port_t rw = MACH_PORT_NULL;
  REC("create rw", "%d", mach_make_memory_entry_64(task, &size, 0, MAP_MEM_NAMED_CREATE | VM_PROT_READ | VM_PROT_WRITE,
                                                   &rw, MACH_PORT_NULL));
  try_map("rw entry mapped rw", rw, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE);
  mach_vm_address_t at;
  REC("rw entry mapped for writing", "%d", map(rw, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, &at));
  *(volatile char*)at = 42;

  // Chromium's ConvertToReadOnly: an entry made of the mapped range, read only.
  size = 0x4000;
  mach_port_t ro = MACH_PORT_NULL;
  REC("ro from mapping", "%d", mach_make_memory_entry_64(task, &size, at, VM_PROT_READ, &ro, MACH_PORT_NULL));
  try_map("ro entry mapped rw", ro, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE);
  try_map("ro entry mapped r max rw", ro, VM_PROT_READ, VM_PROT_READ | VM_PROT_WRITE);
  mach_vm_address_t r;
  kern_return_t kr = map(ro, VM_PROT_READ, VM_PROT_READ, &r);
  REC("ro entry mapped r", "%d", kr);
  if (!kr) {
    REC("ro mapping sees the write", "%d", *(volatile char*)r == 42);
    mach_vm_deallocate(task, r, 0x4000);
  }

  // A read-only view of the writable entry, by its parent.
  size = 0x4000;
  mach_port_t view = MACH_PORT_NULL;
  REC("ro view of rw parent", "%d", mach_make_memory_entry_64(task, &size, 0, VM_PROT_READ, &view, rw));
  if (view) try_map("ro view mapped rw", view, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE);

  // More than the parent gives is refused.
  size = 0x4000;
  mach_port_t wider = MACH_PORT_NULL;
  REC("rw view of ro parent", "%d",
      mach_make_memory_entry_64(task, &size, 0, VM_PROT_READ | VM_PROT_WRITE, &wider, ro));

  // VM_PROT_IS_MASK: what is asked is cut down to what the entry (or the parent) gives,
  // instead of refused (XNU vm_map_enter_mem_object, mach_make_memory_entry).
  try_map("ro entry mapped r max rw masked", ro, VM_PROT_READ, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_IS_MASK);
  try_map("ro entry mapped rw masked", ro, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_IS_MASK,
          VM_PROT_READ | VM_PROT_WRITE | VM_PROT_IS_MASK);
  try_map("ro entry mapped rw masked max only", ro, VM_PROT_READ | VM_PROT_WRITE,
          VM_PROT_READ | VM_PROT_WRITE | VM_PROT_IS_MASK);
  size = 0x4000;
  mach_port_t masked = MACH_PORT_NULL;
  REC("masked rw view of ro parent", "%d",
      mach_make_memory_entry_64(task, &size, 0, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_IS_MASK, &masked, ro));
  if (masked) {
    try_map("masked view mapped rw", masked, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE);
    try_map("masked view mapped r", masked, VM_PROT_READ, VM_PROT_READ);
  }

  // What is left of the protections may be none: then the mapping gives no access. A
  // masked executable request is readable (arm64: executable implies readable) where the
  // maximum lets it be, and nothing where it does not; a current protection beyond the
  // maximum is cut to it; none asked is none given.
  access_of("ro entry mapped x masked, max x masked", ro, VM_PROT_EXECUTE | VM_PROT_IS_MASK,
            VM_PROT_EXECUTE | VM_PROT_IS_MASK);
  access_of("ro entry mapped x masked, max r", ro, VM_PROT_EXECUTE | VM_PROT_IS_MASK, VM_PROT_READ);
  access_of("ro entry mapped x, max r", ro, VM_PROT_EXECUTE, VM_PROT_READ);
  access_of("ro entry mapped x, max x masked", ro, VM_PROT_EXECUTE, VM_PROT_EXECUTE | VM_PROT_IS_MASK);
  access_of("ro entry mapped none, max r", ro, VM_PROT_NONE, VM_PROT_READ);
  access_of("rw entry mapped none, max rw", rw, VM_PROT_NONE, VM_PROT_READ | VM_PROT_WRITE);
  access_of("rw entry mapped wx masked, max rwx masked", rw, VM_PROT_WRITE | VM_PROT_EXECUTE | VM_PROT_IS_MASK,
            VM_PROT_ALL | VM_PROT_IS_MASK);
  access_of("ro entry mapped r, max r", ro, VM_PROT_READ, VM_PROT_READ);

  // A named entry created read only.
  size = 0x4000;
  mach_port_t rdonly = MACH_PORT_NULL;
  REC("create r", "%d", mach_make_memory_entry_64(task, &size, 0, MAP_MEM_NAMED_CREATE | VM_PROT_READ, &rdonly,
                                                  MACH_PORT_NULL));
  if (rdonly) {
    try_map("r entry mapped rw", rdonly, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE);
    try_map("r entry mapped r", rdonly, VM_PROT_READ, VM_PROT_READ);
  }
  mach_vm_deallocate(task, at, 0x4000);
  ABI_END();
  return 0;
}
