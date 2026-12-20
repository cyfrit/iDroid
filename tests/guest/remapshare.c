// SPDX-License-Identifier: GPL-3.0-or-later

// vm_remap without copy: the same pages at two addresses. AttributeGraph grows its table
// this way (a new region four times the size, the old one remapped at its start) and goes
// on using pointers into the old region, so a write at either address has to be read at
// the other, through every growth, and no write made while the table grows may be lost.
#include <mach/mach.h>
#include <mach/vm_map.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

// A region four times `size` whose first `size` bytes are the pages of `old`.
static uint8_t* grow(uint8_t* old, size_t size) {
  uint8_t* fresh = mmap(0, size * 4, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
  if (fresh == MAP_FAILED) return NULL;
  vm_address_t at = (vm_address_t)fresh;
  vm_prot_t cur = 0, max = 0;
  kern_return_t kr = vm_remap(mach_task_self(), &at, size, 0, VM_FLAGS_OVERWRITE, mach_task_self(),
                              (vm_address_t)old, FALSE, &cur, &max, VM_INHERIT_COPY);
  if (kr != KERN_SUCCESS || at != (vm_address_t)fresh) {
    printf("vm_remap: kr %d at %#lx (asked %p)\n", kr, (unsigned long)at, fresh);
    return NULL;
  }
  return fresh;
}

enum { kWords = 64 * 1024 / 8 };
static _Atomic int g_stop;
static uint64_t g_passes;

// Adds one to every word of its region until told to stop.
static void* counter(void* arg) {
  volatile uint64_t* words = arg;
  while (!atomic_load(&g_stop)) {
    for (int i = 0; i < kWords; ++i) words[i]++;
    g_passes++;
  }
  return NULL;
}

int main(void) {
  int bad = 0;
  const size_t k = 256 * 1024;
  uint8_t* a = mmap(0, k, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
  for (size_t i = 0; i < k; ++i) a[i] = (uint8_t)(i * 7 + 1);

  // One growth: the old bytes, then each side's writes at the other.
  uint8_t* b = grow(a, k);
  if (!b) { printf("FAILED\n"); return 0; }
  bad |= memcmp(a, b, k) != 0;
  a[5] = 0xA5;
  bad |= b[5] != 0xA5;
  b[70000] = 0x5A;
  bad |= a[70000] != 0x5A;
  // Past the old size the new region is its own, zero.
  bad |= b[k] != 0 || b[4 * k - 1] != 0;
  b[k + 3] = 9;

  // A second growth, of a region that is part the first one's pages and part its own.
  uint8_t* c = grow(b, 4 * k);
  if (!c) { printf("FAILED\n"); return 0; }
  bad |= memcmp(b, c, 4 * k) != 0 || c[5] != 0xA5 || c[k + 3] != 9;
  a[9] = 0x77;  // the first region still reaches the third
  bad |= b[9] != 0x77 || c[9] != 0x77;
  c[k + 100] = 0x33;
  bad |= b[k + 100] != 0x33;
  c[11] = 0x44;
  bad |= a[11] != 0x44;
  if (bad) printf("the regions differ\n");

  // Export part of the alias as a memory entry. A producer (launchservicesd)
  // keeps writing through the original address after clients map the entry.
  const size_t off = 64 * 1024;
  memory_object_size_t len = 64 * 1024;
  mach_port_t self = mach_task_self(), entry = MACH_PORT_NULL;
  vm_address_t view = 0;
  vm_prot_t rw = VM_PROT_READ | VM_PROT_WRITE;
  kern_return_t kr = mach_make_memory_entry_64(self, &len, (vm_address_t)(b + off), rw, &entry, MACH_PORT_NULL);
  if (!kr) kr = vm_map(self, &view, len, 0, VM_FLAGS_ANYWHERE, entry, 0, FALSE, rw, rw, VM_INHERIT_SHARE);
  if (!kr) {
    vm_address_t private_view = 0;
    a[off] = 0x19;
    if (vm_map(self, &private_view, len, 0, VM_FLAGS_ANYWHERE, entry, 0, TRUE, rw, rw, VM_INHERIT_COPY)) {
      bad = 1;
    } else {
      a[off] = 0x23;
      if (*(volatile uint8_t*)private_view != 0x19) {
        printf("private entry mapping followed a shared write\n");
        bad = 1;
      }
      vm_deallocate(self, private_view, len);
    }
  }
  if (entry) mach_port_deallocate(self, entry);
  if (kr) {
    printf("export remapped pages: kr %d\n", kr);
    bad = 1;
  } else {
    volatile uint8_t* client = (volatile uint8_t*)view;
    a[off + 1] = 0x71;
    bad |= client[1] != 0x71;
    client[2] = 0x72;
    bad |= a[off + 2] != 0x72 || c[off + 2] != 0x72;
    vm_deallocate(self, view, len);
  }

  // A copy of a shared alias must keep the old bytes even on pages the copy
  // hasn't written to. A clean MAP_PRIVATE page would still follow the file.
  vm_address_t snapshot = 0;
  vm_prot_t cur = 0, max = 0;
  a[off] = 0x5A;
  kr = vm_remap(self, &snapshot, len, 0, VM_FLAGS_ANYWHERE, self, (vm_address_t)(b + off),
                TRUE, &cur, &max, VM_INHERIT_COPY);
  if (kr) {
    printf("copy remapped pages: kr %d\n", kr);
    bad = 1;
  } else {
    volatile uint8_t* copy = (volatile uint8_t*)snapshot;
    a[off] = 0xA5;
    if (copy[0] != 0x5A || b[off] != 0xA5) {
      printf("copy followed a write through the original mapping\n");
      bad = 1;
    }
    copy[0] = 0x33;
    bad |= a[off] != 0xA5;
    vm_deallocate(self, snapshot, len);
  }

  // An unreadable source must never produce a successful, zero-filled copy.
  // A failed copy must leave the fixed destination alone.
  snapshot = (vm_address_t)(b + k);
  b[k] = 0x49;
  if (mprotect(b + off, len, PROT_NONE)) { printf("FAILED\n"); return 0; }
  kr = vm_remap(self, &snapshot, len, 0, VM_FLAGS_OVERWRITE, self, (vm_address_t)(b + off),
                TRUE, &cur, &max, VM_INHERIT_COPY);
  if (mprotect(b + off, len, PROT_READ | PROT_WRITE)) { printf("FAILED\n"); return 0; }
  if (kr == KERN_PROTECTION_FAILURE) {
    bad |= b[k] != 0x49;
  } else if (kr || mprotect((void*)snapshot, len, PROT_READ) || *(volatile uint8_t*)snapshot != 0xA5) {
    printf("protected remap lost the source bytes: kr %d\n", kr);
    bad = 1;
  }

  // Overwriting the source itself must capture the old data before detaching
  // the destination from the other aliases.
  snapshot = (vm_address_t)(b + off);
  kr = vm_remap(self, &snapshot, len, 0, VM_FLAGS_OVERWRITE, self, snapshot,
                TRUE, &cur, &max, VM_INHERIT_COPY);
  a[off] = 0x3C;
  if (kr || snapshot != (vm_address_t)(b + off) || b[off] != 0xA5 || c[off] != 0x3C) {
    printf("in-place remap lost data or kept sharing: kr %d\n", kr);
    bad = 1;
  }

  // Shift two blocks by one: the overlapping block must be read before
  // either destination block replaces it.
  snapshot = (vm_address_t)(c + off);
  a[0] = 0x27;
  kr = vm_remap(self, &snapshot, 2 * off, 0, VM_FLAGS_OVERWRITE, self, (vm_address_t)c,
                TRUE, &cur, &max, VM_INHERIT_COPY);
  a[off] = 0x41;
  if (kr || c[off] != 0x27 || c[2 * off] != 0x3C) {
    printf("partially overlapping remap lost data: kr %d\n", kr);
    bad = 1;
  }

  // JavaScriptCore writes through an alias and executes from the original mapping,
  // including when the original view is RX and the alias is remapped RW (W^X).
  uint8_t* code = mmap(NULL, k, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANON | MAP_JIT, -1, 0);
  if (code == MAP_FAILED) { printf("FAILED\n"); return 0; }
  if (mprotect(code, k, PROT_READ | PROT_EXEC) != 0) { printf("FAILED\n"); return 0; }
  uint8_t* alias = grow(code, k);
  if (!alias || mprotect(alias, k, PROT_READ | PROT_WRITE) != 0) { printf("FAILED\n"); return 0; }
  alias[7] = 0x5A;
  bad |= code[7] != 0x5A;

  // A thread writes the old region while it grows: every one of its writes is in both.
  uint64_t* old = mmap(0, kWords * 8, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
  pthread_t t;
  pthread_create(&t, NULL, counter, old);
  uint64_t* grown = NULL;
  for (int round = 0; round < 20 && !bad; ++round) {
    uint64_t* fresh = (uint64_t*)grow((uint8_t*)(grown ? grown : old), kWords * 8);
    if (!fresh) { bad = 1; break; }
    // Only the first maps the thread's region; the later ones map a region that maps it.
    grown = fresh;
  }
  atomic_store(&g_stop, 1);
  pthread_join(t, NULL);
  if (grown) {
    for (int i = 0; i < kWords; ++i) {
      if (old[i] != g_passes || grown[i] != g_passes) {
        printf("word %d: %llu in the old region, %llu in the grown one, %llu passes\n", i,
               (unsigned long long)old[i], (unsigned long long)grown[i], (unsigned long long)g_passes);
        bad = 1;
        break;
      }
    }
  }

  printf(bad ? "FAILED\n" : "done\n");
  return 0;
}
