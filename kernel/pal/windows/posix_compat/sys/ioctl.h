// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "pal/windows/win_posix_api.h"
#define FIONREAD    0x541B
#define TIOCOUTQ    0x5411
#define FIONBIO     0x5421
#define TIOCGWINSZ  0x5413
#define TIOCSWINSZ  0x5414
#define SIOCGIFADDR 0x8915
#define SIOCGIFFLAGS 0x8913
#define SIOCGIFNETMASK 0x891B
#define SIOCGIFMTU  0x8921
#define SIOCGIFHWADDR 0x8927
struct winsize { unsigned short ws_row, ws_col, ws_xpixel, ws_ypixel; };
#ifndef IDROID_WIN_PAL_IMPL
#define ioctl idroid_win_ioctl
#endif
