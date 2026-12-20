// SPDX-License-Identifier: GPL-3.0-or-later

// Darwin's resource limits: the resource numbers, and setrlimit's checks.
#include "rlimit.h"

#include <sys/resource.h>

namespace idroid::rlimit {

// Darwin's numbers are not the host's: on Linux, AS is 9 (RSS is 5), MEMLOCK 8,
// NPROC 6 and NOFILE 7.
int host_resource(unsigned which) {
  switch (which) {
    case 0: return RLIMIT_CPU;
    case 1: return RLIMIT_FSIZE;
    case 2: return RLIMIT_DATA;
    case 3: return RLIMIT_STACK;
    case 4: return RLIMIT_CORE;
    case 5: return RLIMIT_AS;
    case 6: return RLIMIT_MEMLOCK;
    case 7: return RLIMIT_NPROC;
    case 8: return RLIMIT_NOFILE;
    default: return -1;
  }
}

SetResult check_set(uint64_t cur, uint64_t max, uint64_t old_max, bool superuser) {
  if (cur > max) return SetResult::kInvalid;
  if ((cur > old_max || max > old_max) && !superuser) return SetResult::kPerm;
  return SetResult::kOk;
}

}  // namespace idroid::rlimit
