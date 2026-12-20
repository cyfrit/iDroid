// SPDX-License-Identifier: GPL-3.0-or-later

//go:build cgo

package main

/*
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

enum { kCores = 64, kAsks = 2, kRan = 1, kTraps = 2 };
struct answer { uint64_t code; uint32_t state; };

static sigjmp_buf on_trap;
static void trapped(int sig) { (void)sig; siglongjmp(on_trap, 1); }

// Runs one PACGA on each core this process may use. In a child, which may move between the cores
// and take SIGILL as it likes: the instruction is there to run only if the core has it. One
// thread for all of them, and nothing here but what a child of a process with threads may call.
static int ask_cores(struct answer* got) {
  pid_t pid = fork();
  if (pid == 0) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = trapped;
    sigaction(SIGILL, &sa, 0);
    sigset_t ill;
    sigemptyset(&ill);
    sigaddset(&ill, SIGILL);
    sigprocmask(SIG_UNBLOCK, &ill, 0);
    for (int cpu = 0; cpu < kCores; ++cpu) {
      cpu_set_t one;
      CPU_ZERO(&one);
      CPU_SET(cpu, &one);
      if (sched_setaffinity(0, sizeof one, &one) != 0) continue;  // none such, or not for us
      if (sigsetjmp(on_trap, 1)) {
        got[cpu].state = kTraps;
        continue;
      }
      register uint64_t value __asm__("x0") = 0x0123456789abcdefull;
      register uint64_t modifier __asm__("x1") = 0xfedcba9876543210ull;
      __asm__ volatile(".inst 0x9ac13000" : "+r"(value) : "r"(modifier));  // pacga x0, x0, x1
      got[cpu].code = value;
      got[cpu].state = kRan;
    }
    _exit(0);
  }
  int status = -1;
  if (pid > 0)
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
  return pid > 0 && status == 0 ? 0 : -1;
}

// Two children ask, one after the other. Linux has both inherit the key of the thread that forks
// them. Huawei's 5.10.43 for the Kirins gives each new thread, and each child, a key of its own:
// there all cores agree within a thread, and no two threads or children do. A child is enough to
// see it, and a second thread in one is not to be had: fork() leaves it without Go's threads, and
// pthread_create() could wait for a lock one of them held. A child that fails leaves no answers,
// and the other's stand.
static void ask_twice(struct answer* out) {
  size_t len = sizeof(struct answer) * kCores * kAsks;
  struct answer* got = mmap(0, len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if (got == MAP_FAILED) return;
  for (int i = 0; i < kAsks; ++i)
    if (ask_cores(got + i * kCores) != 0) memset(got + i * kCores, 0, sizeof(struct answer) * kCores);
  memcpy(out, got, len);
  munmap(got, len);
}
*/
import "C"

// pacgaByCore asks each core this process may run on, then each again from a second child.
// Empty where both fail.
func pacgaByCore() []coreCode {
	var got [C.kCores * C.kAsks]C.struct_answer
	C.ask_twice(&got[0])
	var cores []coreCode
	for i, a := range got {
		if a.state != 0 {
			cores = append(cores, coreCode{i % C.kCores, uint64(a.code), a.state == C.kTraps})
		}
	}
	return cores
}
