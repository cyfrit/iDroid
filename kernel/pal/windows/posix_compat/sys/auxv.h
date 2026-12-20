// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#define AT_HWCAP  16
#define AT_HWCAP2 26
#define AT_PAGESZ 6
inline unsigned long getauxval(unsigned long) { return 0; }
