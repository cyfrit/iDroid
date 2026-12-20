// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "pal/windows/win_posix_api.h"
#define PR_SET_PDEATHSIG 1
#define PR_GET_DUMPABLE  3
#define PR_SET_DUMPABLE  4
#define PR_SET_NAME      15
#define PR_GET_NAME      16
#define PR_SET_SECCOMP   22
#define PR_SET_NO_NEW_PRIVS 38
#define PR_PAC_RESET_KEYS 54
#define PR_PAC_SET_ENABLED_KEYS 60
#ifndef IDROID_WIN_PAL_IMPL
#define prctl idroid_win_prctl
#endif
