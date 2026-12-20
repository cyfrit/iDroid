// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include_next <time.h>
#include "pal/windows/win_posix_api.h"
#ifndef CLOCK_REALTIME
#define CLOCK_REALTIME           0
#endif
#ifndef CLOCK_MONOTONIC
#define CLOCK_MONOTONIC          1
#endif
#ifndef CLOCK_PROCESS_CPUTIME_ID
#define CLOCK_PROCESS_CPUTIME_ID 2
#endif
#ifndef CLOCK_THREAD_CPUTIME_ID
#define CLOCK_THREAD_CPUTIME_ID  3
#endif
#ifndef CLOCK_MONOTONIC_RAW
#define CLOCK_MONOTONIC_RAW      4
#endif
#ifndef CLOCK_REALTIME_COARSE
#define CLOCK_REALTIME_COARSE    5
#endif
#ifndef CLOCK_MONOTONIC_COARSE
#define CLOCK_MONOTONIC_COARSE   6
#endif
#ifndef CLOCK_BOOTTIME
#define CLOCK_BOOTTIME           7
#endif
#ifndef IDROID_WIN_PAL_IMPL
#define clock_gettime idroid_win_clock_gettime
#define nanosleep     idroid_win_nanosleep
#endif
