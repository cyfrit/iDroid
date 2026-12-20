// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <sys/types.h>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cerrno>
#include "pal/windows/win_posix_api.h"

#ifndef SEEK_SET
#define SEEK_SET 0
#define SEEK_CUR 1
#define SEEK_END 2
#endif
#ifndef F_OK
#define F_OK 0
#define X_OK 1
#define W_OK 2
#define R_OK 4
#endif
#ifndef STDIN_FILENO
#define STDIN_FILENO  0
#define STDOUT_FILENO 1
#define STDERR_FILENO 2
#endif
#ifndef _SC_CLK_TCK
#define _SC_CLK_TCK 2
#define _SC_OPEN_MAX 4
#define _SC_PAGESIZE 30
#define _SC_PAGE_SIZE 30
#define _SC_NPROCESSORS_CONF 83
#define _SC_NPROCESSORS_ONLN 84
#endif

#ifndef IDROID_WIN_PAL_IMPL
inline int close(int fd) { return idroid_win_close(fd); }
inline intptr_t read(int fd, void* buf, size_t n) { return idroid_win_read(fd, buf, n); }
inline intptr_t write(int fd, const void* buf, size_t n) { return idroid_win_write(fd, buf, n); }
inline intptr_t pread(int fd, void* buf, size_t n, int64_t off) { return idroid_win_pread(fd, buf, n, off); }
inline intptr_t pwrite(int fd, const void* buf, size_t n, int64_t off) { return idroid_win_pwrite(fd, buf, n, off); }
inline int64_t lseek(int fd, int64_t off, int w) { return idroid_win_lseek(fd, off, w); }
inline int ftruncate(int fd, int64_t len) { return idroid_win_ftruncate(fd, len); }
inline int truncate(const char* p, int64_t len) { return idroid_win_truncate(p, len); }
inline int fsync(int fd) { return idroid_win_fsync(fd); }
inline int fdatasync(int fd) { return idroid_win_fdatasync(fd); }
inline int dup(int oldfd) { return idroid_win_dup(oldfd); }
inline int dup2(int oldfd, int newfd) { return idroid_win_dup2(oldfd, newfd); }
inline int dup3(int oldfd, int newfd, int flags) { return idroid_win_dup3(oldfd, newfd, flags); }
inline int pipe(int p[2]) { return idroid_win_pipe(p); }
inline int pipe2(int p[2], int flags) { return idroid_win_pipe2(p, flags); }
inline int access(const char* p, int m) { return idroid_win_access(p, m); }
inline int faccessat(int d, const char* p, int m, int f) { return idroid_win_faccessat(d, p, m, f); }
inline int unlink(const char* p) { return idroid_win_unlink(p); }
inline int unlinkat(int d, const char* p, int f) { return idroid_win_unlinkat(d, p, f); }
inline int rmdir(const char* p) { return idroid_win_rmdir(p); }
inline int link(const char* o, const char* n) { return idroid_win_link(o, n); }
inline int linkat(int od, const char* o, int nd, const char* n, int f) { return idroid_win_linkat(od, o, nd, n, f); }
inline int symlink(const char* t, const char* l) { return idroid_win_symlink(t, l); }
inline int symlinkat(const char* t, int nd, const char* l) { return idroid_win_symlinkat(t, nd, l); }
inline intptr_t readlink(const char* p, char* b, size_t s) { return idroid_win_readlink(p, b, s); }
inline intptr_t readlinkat(int d, const char* p, char* b, size_t s) { return idroid_win_readlinkat(d, p, b, s); }
inline int chown(const char* p, uid_t o, gid_t g) { return idroid_win_chown(p, o, g); }
inline int fchown(int fd, uid_t o, gid_t g) { return idroid_win_fchown(fd, o, g); }
inline int fchownat(int d, const char* p, uid_t o, gid_t g, int f) { return idroid_win_fchownat(d, p, o, g, f); }
inline int chdir(const char* p) { return idroid_win_chdir(p); }
inline int fchdir(int fd) { return idroid_win_fchdir(fd); }
inline char* getcwd(char* b, size_t s) { return idroid_win_getcwd(b, s); }
inline int isatty(int fd) { return idroid_win_isatty(fd); }
#include <process.h>
inline int getppid(void) { return idroid_win_getppid(); }
inline int gettid(void) { return idroid_win_gettid(); }
inline int getpgrp(void) { return idroid_win_getpid(); }
inline int setpgid(int, int) { return 0; }
inline int setsid(void) { return idroid_win_getpid(); }
inline uid_t getuid(void) { return idroid_win_getuid(); }
inline uid_t geteuid(void) { return idroid_win_geteuid(); }
inline gid_t getgid(void) { return idroid_win_getgid(); }
inline gid_t getegid(void) { return idroid_win_getegid(); }
inline pid_t fork(void) { return idroid_win_fork(); }
inline int pause(void) { return idroid_win_pause(); }
inline unsigned int sleep(unsigned int s) { return idroid_win_sleep(s); }
inline int usleep(unsigned int u) { return idroid_win_usleep(u); }
inline long sysconf(int n) { return idroid_win_sysconf(n); }
inline char* realpath(const char* p, char* r) { return idroid_win_realpath(p, r); }
inline int renameat(int od, const char* o, int nd, const char* n) { return idroid_win_renameat(od, o, nd, n); }
inline int renameat2(int od, const char* o, int nd, const char* n, unsigned int f) { return idroid_win_renameat2(od, o, nd, n, f); }
#define rename idroid_win_rename
#define syscall idroid_win_syscall
#endif
