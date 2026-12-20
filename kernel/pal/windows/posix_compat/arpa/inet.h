// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <netinet/in.h>
#include "pal/windows/win_posix_api.h"
#ifndef IDROID_WIN_PAL_IMPL
inline int inet_pton(int af, const char* src, void* dst) { return idroid_win_inet_pton(af, src, dst); }
inline const char* inet_ntop(int af, const void* src, char* dst, socklen_t sz) { return idroid_win_inet_ntop(af, src, dst, sz); }
#endif
