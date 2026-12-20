// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <sys/types.h>
#include <ctime>
#include <cerrno>
#include "pal/windows/win_posix_api.h"

#ifndef S_IFMT
#define S_IFMT   0170000
#define S_IFIFO  0010000
#define S_IFCHR  0020000
#define S_IFDIR  0040000
#define S_IFBLK  0060000
#define S_IFREG  0100000
#define S_IFLNK  0120000
#define S_IFSOCK 0140000
#endif
#define S_ISFIFO(m) (((m) & S_IFMT) == S_IFIFO)
#define S_ISCHR(m)  (((m) & S_IFMT) == S_IFCHR)
#define S_ISDIR(m)  (((m) & S_IFMT) == S_IFDIR)
#define S_ISBLK(m)  (((m) & S_IFMT) == S_IFBLK)
#define S_ISREG(m)  (((m) & S_IFMT) == S_IFREG)
#define S_ISLNK(m)  (((m) & S_IFMT) == S_IFLNK)
#define S_ISSOCK(m) (((m) & S_IFMT) == S_IFSOCK)

#ifndef S_ISUID
#define S_ISUID 04000
#define S_ISGID 02000
#define S_ISVTX 01000
#define S_IRWXU 00700
#define S_IRUSR 00400
#define S_IWUSR 00200
#define S_IXUSR 00100
#define S_IRWXG 00070
#define S_IRGRP 00040
#define S_IWGRP 00020
#define S_IXGRP 00010
#define S_IRWXO 00007
#define S_IROTH 00004
#define S_IWOTH 00002
#define S_IXOTH 00001
#endif

#ifndef UTIME_NOW
#define UTIME_NOW  ((1L << 30) - 1L)
#define UTIME_OMIT ((1L << 30) - 2L)
#endif

#ifndef IDROID_WIN_PAL_IMPL
struct stat {
  uint64_t st_dev;
  uint64_t st_ino;
  uint64_t st_nlink;
  uint32_t st_mode;
  uint32_t st_uid;
  uint32_t st_gid;
  uint32_t __pad0;
  uint64_t st_rdev;
  int64_t st_size;
  int64_t st_blksize;
  int64_t st_blocks;
  union { struct timespec st_atim; time_t st_atime; };
  union { struct timespec st_mtim; time_t st_mtime; };
  union { struct timespec st_ctim; time_t st_ctime; };
};
static_assert(sizeof(struct stat) == sizeof(struct idroid_stat));

inline int stat(const char* p, struct stat* s) { return idroid_win_stat(p, reinterpret_cast<struct idroid_stat*>(s)); }
inline int lstat(const char* p, struct stat* s) { return idroid_win_lstat(p, reinterpret_cast<struct idroid_stat*>(s)); }
inline int fstat(int fd, struct stat* s) { return idroid_win_fstat(fd, reinterpret_cast<struct idroid_stat*>(s)); }
inline int fstatat(int dirfd, const char* p, struct stat* s, int fl) { return idroid_win_fstatat(dirfd, p, reinterpret_cast<struct idroid_stat*>(s), fl); }
inline int mkdir(const char* p, uint32_t m) { return idroid_win_mkdir(p, m); }
inline int mkdirat(int dirfd, const char* p, uint32_t m) { return idroid_win_mkdirat(dirfd, p, m); }
inline int chmod(const char* p, uint32_t m) { return idroid_win_chmod(p, m); }
inline int fchmod(int fd, uint32_t m) { return idroid_win_fchmod(fd, m); }
inline int fchmodat(int dirfd, const char* p, uint32_t m, int fl) { return idroid_win_fchmodat(dirfd, p, m, fl); }
inline int utimensat(int dirfd, const char* p, const struct timespec t[2], int fl) { return idroid_win_utimensat(dirfd, p, t, fl); }
inline int futimens(int fd, const struct timespec t[2]) { return idroid_win_futimens(fd, t); }
inline uint32_t umask(uint32_t m) { return idroid_win_umask(m); }
inline int mkfifo(const char*, uint32_t) { errno = ENOSYS; return -1; }
inline int mknod(const char*, uint32_t, uint64_t) { errno = ENOSYS; return -1; }
#endif
