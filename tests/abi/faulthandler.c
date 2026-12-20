// SPDX-License-Identifier: GPL-3.0-or-later

// A fault the program catches (a JVM's implicit null checks, safepoint polls and stack
// banging): its handler gets the signal and the faulting address, and the program goes on
// where the handler sends it (siglongjmp here; a JVM changes the context's pc). An address
// with nothing mapped (a page just unmapped too) is SIGSEGV; a page whose protection refuses the access, SIGBUS (XNU's KERN_PROTECTION_FAILURE).
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "abi.h"

static sigjmp_buf back;
static volatile sig_atomic_t got_signal;
static volatile uintptr_t got_addr;

static void on_fault(int sig, siginfo_t* si, void* uc) {
  (void)uc;
  got_signal = sig;
  got_addr = (uintptr_t)si->si_addr;
  siglongjmp(back, 1);
}

static void probe(const char* key, volatile char* p, int write) {
  got_signal = 0;
  got_addr = 0;
  int resumed = 0;
  if (sigsetjmp(back, 1) == 0) {
    if (write) *p = 1;
    else (void)*p;
  } else {
    resumed = 1;
  }
  REC(key, "signal=%d at the address=%d resumed=%d", (int)got_signal, got_addr == (uintptr_t)p, resumed);
}

int main(void) {
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_sigaction = on_fault;
  sa.sa_flags = SA_SIGINFO;
  sigemptyset(&sa.sa_mask);
  if (sigaction(SIGSEGV, &sa, NULL) != 0 || sigaction(SIGBUS, &sa, NULL) != 0) return 1;

  probe("read of 0x8", (volatile char*)8, 0);
  char* ro = mmap(NULL, (size_t)getpagesize(), PROT_READ, MAP_PRIVATE | MAP_ANON, -1, 0);
  if (ro == MAP_FAILED) return 1;
  probe("write to a read-only page", ro + 16, 1);
  probe("read of 0x8 again", (volatile char*)8, 0);
  munmap(ro, (size_t)getpagesize());
  probe("read of a page just unmapped", ro + 16, 0);

  ABI_END();
  return 0;
}
