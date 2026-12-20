// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <sys/types.h>
#include "pal/windows/win_posix_api.h"
#ifndef IDROID_WIN_PAL_IMPL
#define iovec idroid_iovec
inline intptr_t readv(int fd, const struct iovec* iov, int iovcnt) { return idroid_win_readv(fd, iov, iovcnt); }
inline intptr_t writev(int fd, const struct iovec* iov, int iovcnt) { return idroid_win_writev(fd, iov, iovcnt); }
inline intptr_t preadv(int fd, const struct iovec* iov, int iovcnt, int64_t off) { return idroid_win_preadv(fd, iov, iovcnt, off); }
inline intptr_t pwritev(int fd, const struct iovec* iov, int iovcnt, int64_t off) { return idroid_win_pwritev(fd, iov, iovcnt, off); }
inline intptr_t process_vm_readv(pid_t pid, const struct iovec* liov, unsigned long liovcnt,
                                 const struct iovec* riov, unsigned long riovcnt, unsigned long flags) {
  return idroid_win_process_vm_readv(pid, liov, liovcnt, riov, riovcnt, flags);
}
inline intptr_t process_vm_writev(pid_t pid, const struct iovec* liov, unsigned long liovcnt,
                                  const struct iovec* riov, unsigned long riovcnt, unsigned long flags) {
  return idroid_win_process_vm_writev(pid, liov, liovcnt, riov, riovcnt, flags);
}
#endif
