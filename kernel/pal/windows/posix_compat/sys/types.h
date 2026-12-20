// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include_next <sys/types.h>
#include <cstdint>
#ifndef _IDROID_WIN_TYPES_DEFINED
#define _IDROID_WIN_TYPES_DEFINED
typedef uint32_t uid_t;
typedef uint32_t gid_t;
typedef int32_t id_t;
typedef uint64_t rlim_t;
typedef uint64_t fsblkcnt_t;
typedef uint64_t fsfilcnt_t;
typedef uint32_t nlink_t;
typedef int64_t blksize_t;
typedef int64_t blkcnt_t;
typedef uint32_t socklen_t;
typedef uint16_t sa_family_t;
typedef uint16_t in_port_t;
typedef uint32_t in_addr_t;
#endif
