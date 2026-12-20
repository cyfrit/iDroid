// SPDX-License-Identifier: GPL-3.0-or-later

// Darwin's resource limits (XNU bsd/sys/resource.h, bsd/kern/kern_resource.c): the
// resource numbers, and what setrlimit accepts.
#pragma once
#include <cstdint>

namespace idroid::rlimit {

// RLIM_INFINITY.
inline constexpr uint64_t kInfinity = ~0ull;

// What setrlimit answers.
enum class SetResult { kOk, kInvalid, kPerm };

// Darwin's resource number -> the host's RLIMIT_*, or -1 where the host has none.
int host_resource(unsigned which);

// XNU's dosetrlimit checks: the soft limit may not exceed the hard one, and only the
// superuser may raise the hard one (or the soft one above it).
SetResult check_set(uint64_t cur, uint64_t max, uint64_t old_max, bool superuser);

}  // namespace idroid::rlimit
