// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <sys/types.h>
#include "pal/windows/win_posix_api.h"

#define PROT_NONE  0x0
#define PROT_READ  0x1
#define PROT_WRITE 0x2
#define PROT_EXEC  0x4

#define MAP_SHARED          0x01
#define MAP_PRIVATE         0x02
#define MAP_FIXED           0x10
#define MAP_ANONYMOUS       0x20
#define MAP_ANON            MAP_ANONYMOUS
#define MAP_NORESERVE       0x4000
#define MAP_POPULATE        0x8000
#define MAP_FIXED_NOREPLACE 0x100000
#define MAP_FAILED          ((void*)-1)

#define MADV_NORMAL     0
#define MADV_RANDOM     1
#define MADV_SEQUENTIAL 2
#define MADV_WILLNEED   3
#define MADV_DONTNEED   4
#define MADV_FREE       8
#define MADV_REMOVE     9
#define MADV_DONTFORK   10
#define MADV_DOFORK     11

#define MREMAP_MAYMOVE 1
#define MREMAP_FIXED   2

#define MS_ASYNC      1
#define MS_INVALIDATE 2
#define MS_SYNC       4

#define MFD_CLOEXEC 1U

#ifndef IDROID_WIN_PAL_IMPL
#define mmap         idroid_win_mmap
#define munmap       idroid_win_munmap
#define mprotect     idroid_win_mprotect
#define madvise      idroid_win_madvise
#define mremap       idroid_win_mremap
#define msync        idroid_win_msync
#define mlock        idroid_win_mlock
#define munlock      idroid_win_munlock
#define mincore      idroid_win_mincore
#define memfd_create idroid_win_memfd_create
#endif
