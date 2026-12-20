// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "pal/windows/win_posix_api.h"
#define GRND_NONBLOCK 1
#define GRND_RANDOM   2
#ifndef IDROID_WIN_PAL_IMPL
inline intptr_t getrandom(void* b, size_t n, unsigned int f) { return idroid_win_getrandom(b, n, f); }
#endif
