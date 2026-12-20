// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "trap.h"

namespace idroid::sysv_sem {
void init();
void release(int32_t pid);
trap::Sys get(int32_t key, int count, int flags);
trap::Sys control(int id, int index, int command, uint64_t arg);
trap::Sys operate(int id, uint64_t ops, int count);
}  // namespace idroid::sysv_sem
