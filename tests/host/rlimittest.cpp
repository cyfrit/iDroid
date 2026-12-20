// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of Darwin's resource limits (kernel/rlimit.cpp): Darwin's resource numbers
// map to the host's, and setrlimit's checks are XNU's (bsd/kern/kern_resource.c:
// dosetrlimit) - the soft limit may not exceed the hard one (EINVAL), and only the
// superuser may raise the hard one, or the soft one above it (EPERM). XNU keeps the
// limits per process, so fork and exec inherit them; ikernel leaves that to the host.
//   scripts/test-host.sh
#include <sys/resource.h>

#include <cstdint>
#include <cstdio>

#include "../../kernel/rlimit.h"

static int failures;

static const char* name(idroid::rlimit::SetResult r) {
  switch (r) {
    case idroid::rlimit::SetResult::kOk: return "ok";
    case idroid::rlimit::SetResult::kInvalid: return "EINVAL";
    case idroid::rlimit::SetResult::kPerm: return "EPERM";
  }
  return "?";
}

static void expect(idroid::rlimit::SetResult want, uint64_t cur, uint64_t max, uint64_t old_max,
                   bool superuser, const char* what) {
  idroid::rlimit::SetResult got = idroid::rlimit::check_set(cur, max, old_max, superuser);
  if (got != want) {
    fprintf(stderr, "FAIL %s: got %s, want %s\n", what, name(got), name(want));
    ++failures;
  }
}

static void maps(unsigned darwin, int host, const char* what) {
  int got = idroid::rlimit::host_resource(darwin);
  if (got != host) {
    fprintf(stderr, "FAIL %s: got %d, want %d\n", what, got, host);
    ++failures;
  }
}

int main() {
  maps(0, RLIMIT_CPU, "RLIMIT_CPU");
  maps(1, RLIMIT_FSIZE, "RLIMIT_FSIZE");
  maps(2, RLIMIT_DATA, "RLIMIT_DATA");
  maps(3, RLIMIT_STACK, "RLIMIT_STACK");
  maps(4, RLIMIT_CORE, "RLIMIT_CORE");
  maps(5, RLIMIT_AS, "RLIMIT_AS");
  maps(6, RLIMIT_MEMLOCK, "RLIMIT_MEMLOCK");
  maps(7, RLIMIT_NPROC, "RLIMIT_NPROC");
  maps(8, RLIMIT_NOFILE, "RLIMIT_NOFILE");
  // RLIM_NLIMITS is 9: no resource is numbered 9.
  maps(9, -1, "9 is not a resource");
  // The POSIX flag (0x1000) is the caller's to clear, not a resource of its own.
  maps(0x1000, -1, "the POSIX flag alone");

  constexpr uint64_t inf = idroid::rlimit::kInfinity;
  // Nothing above the hard limit: allowed, root or not.
  expect(idroid::rlimit::SetResult::kOk, 100, 200, 200, false, "lowering the soft limit");
  expect(idroid::rlimit::SetResult::kOk, 200, 200, 200, false, "soft at the hard limit");
  expect(idroid::rlimit::SetResult::kOk, 100, 100, 200, false, "lowering both");
  expect(idroid::rlimit::SetResult::kOk, inf, inf, inf, false, "infinity at infinity");
  // A soft limit above the hard one is EINVAL, even for root.
  expect(idroid::rlimit::SetResult::kInvalid, 201, 200, 200, false, "soft above hard");
  expect(idroid::rlimit::SetResult::kInvalid, 201, 200, 200, true, "soft above hard, as root");
  // Raising the hard limit (or the soft one above it) is the superuser's.
  expect(idroid::rlimit::SetResult::kPerm, 100, 300, 200, false, "raising the hard limit");
  expect(idroid::rlimit::SetResult::kOk, 100, 300, 200, true, "raising the hard limit, as root");
  expect(idroid::rlimit::SetResult::kPerm, 300, 300, 200, false, "soft above the old hard");
  expect(idroid::rlimit::SetResult::kPerm, inf, inf, 1024, false, "infinity");
  expect(idroid::rlimit::SetResult::kOk, inf, inf, 1024, true, "infinity, as root");

  if (failures) {
    fprintf(stderr, "rlimittest: %d failed\n", failures);
    return 1;
  }
  printf("rlimittest: all ok\n");
  return 0;
}
