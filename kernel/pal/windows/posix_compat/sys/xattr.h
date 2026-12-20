// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "pal/windows/win_posix_api.h"
#define XATTR_CREATE  1
#define XATTR_REPLACE 2
#ifndef IDROID_WIN_PAL_IMPL
#define getxattr    idroid_win_getxattr
#define lgetxattr   idroid_win_lgetxattr
#define fgetxattr   idroid_win_fgetxattr
#define setxattr    idroid_win_setxattr
#define lsetxattr   idroid_win_lsetxattr
#define fsetxattr   idroid_win_fsetxattr
#define removexattr idroid_win_removexattr
#define lremovexattr idroid_win_lremovexattr
#define fremovexattr idroid_win_fremovexattr
#define listxattr   idroid_win_listxattr
#define llistxattr  idroid_win_llistxattr
#define flistxattr  idroid_win_flistxattr
#endif
