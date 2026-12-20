// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "pal/windows/win_posix_api.h"
#ifndef IDROID_WIN_PAL_IMPL
#define utsname idroid_utsname
inline int uname(struct utsname* b) { return idroid_win_uname(b); }
#endif
