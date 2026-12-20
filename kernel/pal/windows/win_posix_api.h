// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#if defined(_WIN32)

#include <cstddef>
#include <cstdint>
#include <ctime>

// Canonical POSIX-64 struct stat for Windows ikernel (64-bit st_ino, 64-bit st_size,
// timespec st_atim/st_mtim/st_ctim, st_blocks, st_blksize).
struct idroid_stat {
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
  struct timespec st_atim;
  struct timespec st_mtim;
  struct timespec st_ctim;
};

struct idroid_iovec {
  void* iov_base;
  size_t iov_len;
};

struct idroid_pollfd {
  int fd;
  short events;
  short revents;
};

struct idroid_statfs {
  uint64_t f_type;
  uint64_t f_bsize;
  uint64_t f_blocks;
  uint64_t f_bfree;
  uint64_t f_bavail;
  uint64_t f_files;
  uint64_t f_ffree;
  struct { int val[2]; } f_fsid;
  uint64_t f_namelen;
  uint64_t f_frsize;
  uint64_t f_flags;
  uint64_t f_spare[4];
};

struct idroid_dirent {
  uint64_t d_ino;
  int64_t d_off;
  uint16_t d_reclen;
  uint8_t d_type;
  char d_name[256];
};

struct idroid_DIR;

struct idroid_epoll_event {
  uint32_t events;
  union {
    void* ptr;
    int fd;
    uint32_t u32;
    uint64_t u64;
  } data;
};

struct idroid_itimerspec {
  struct timespec it_interval;
  struct timespec it_value;
};

struct idroid_rlimit {
  uint64_t rlim_cur;
  uint64_t rlim_max;
};

struct idroid_utsname {
  char sysname[65];
  char nodename[65];
  char release[65];
  char version[65];
  char machine[65];
  char domainname[65];
};

struct idroid_sysinfo {
  int64_t uptime;
  uint64_t loads[3];
  uint64_t totalram;
  uint64_t freeram;
  uint64_t sharedram;
  uint64_t bufferram;
  uint64_t totalswap;
  uint64_t freeswap;
  uint16_t procs;
  uint16_t pad;
  uint64_t totalhigh;
  uint64_t freehigh;
  uint32_t mem_unit;
};

struct idroid_flock {
  short l_type;
  short l_whence;
  int64_t l_start;
  int64_t l_len;
  int l_pid;
};

struct idroid_msghdr {
  void* msg_name;
  uint32_t msg_namelen;
  struct idroid_iovec* msg_iov;
  size_t msg_iovlen;
  void* msg_control;
  size_t msg_controllen;
  int msg_flags;
};

struct idroid_cmsghdr {
  size_t cmsg_len;
  int cmsg_level;
  int cmsg_type;
};

struct idroid_ifaddrs {
  struct idroid_ifaddrs* ifa_next;
  char* ifa_name;
  unsigned int ifa_flags;
  void* ifa_addr;
  void* ifa_netmask;
  union {
    void* ifu_broadaddr;
    void* ifu_dstaddr;
  } ifa_ifu;
  void* ifa_data;
};

extern "C" {

// Filesystem & FD operations (win_fs.cpp)
int idroid_win_open(const char* path, int flags, ...);
int idroid_win_openat(int dirfd, const char* path, int flags, ...);
int idroid_win_close(int fd);
intptr_t idroid_win_read(int fd, void* buf, size_t count);
intptr_t idroid_win_write(int fd, const void* buf, size_t count);
intptr_t idroid_win_pread(int fd, void* buf, size_t count, int64_t offset);
intptr_t idroid_win_pwrite(int fd, const void* buf, size_t count, int64_t offset);
intptr_t idroid_win_readv(int fd, const struct idroid_iovec* iov, int iovcnt);
intptr_t idroid_win_writev(int fd, const struct idroid_iovec* iov, int iovcnt);
intptr_t idroid_win_preadv(int fd, const struct idroid_iovec* iov, int iovcnt, int64_t offset);
intptr_t idroid_win_pwritev(int fd, const struct idroid_iovec* iov, int iovcnt, int64_t offset);
intptr_t idroid_win_process_vm_readv(int pid, const struct idroid_iovec* local_iov, unsigned long liovcnt,
                                     const struct idroid_iovec* remote_iov, unsigned long riovcnt,
                                     unsigned long flags);
intptr_t idroid_win_process_vm_writev(int pid, const struct idroid_iovec* local_iov, unsigned long liovcnt,
                                      const struct idroid_iovec* remote_iov, unsigned long riovcnt,
                                      unsigned long flags);
int64_t idroid_win_lseek(int fd, int64_t offset, int whence);
int idroid_win_ftruncate(int fd, int64_t length);
int idroid_win_truncate(const char* path, int64_t length);
int idroid_win_fsync(int fd);
int idroid_win_fdatasync(int fd);
int idroid_win_dup(int oldfd);
int idroid_win_dup2(int oldfd, int newfd);
int idroid_win_dup3(int oldfd, int newfd, int flags);
int idroid_win_pipe(int pipefd[2]);
int idroid_win_pipe2(int pipefd[2], int flags);
int idroid_win_fcntl(int fd, int cmd, ...);
int idroid_win_flock(int fd, int operation);
int idroid_win_ioctl(int fd, unsigned long request, ...);

int idroid_win_stat(const char* path, struct idroid_stat* st);
int idroid_win_lstat(const char* path, struct idroid_stat* st);
int idroid_win_fstat(int fd, struct idroid_stat* st);
int idroid_win_fstatat(int dirfd, const char* path, struct idroid_stat* st, int flags);
int idroid_win_statfs(const char* path, struct idroid_statfs* buf);
int idroid_win_fstatfs(int fd, struct idroid_statfs* buf);
int idroid_win_access(const char* path, int mode);
int idroid_win_faccessat(int dirfd, const char* path, int mode, int flags);
int idroid_win_unlink(const char* path);
int idroid_win_unlinkat(int dirfd, const char* path, int flags);
int idroid_win_rmdir(const char* path);
int idroid_win_mkdir(const char* path, uint32_t mode);
int idroid_win_mkdirat(int dirfd, const char* path, uint32_t mode);
int idroid_win_rename(const char* oldpath, const char* newpath);
int idroid_win_renameat(int olddirfd, const char* oldpath, int newdirfd, const char* newpath);
int idroid_win_renameat2(int olddirfd, const char* oldpath, int newdirfd, const char* newpath, unsigned int flags);
int idroid_win_link(const char* oldpath, const char* newpath);
int idroid_win_linkat(int olddirfd, const char* oldpath, int newdirfd, const char* newpath, int flags);
int idroid_win_symlink(const char* target, const char* linkpath);
int idroid_win_symlinkat(const char* target, int newdirfd, const char* linkpath);
intptr_t idroid_win_readlink(const char* path, char* buf, size_t bufsiz);
intptr_t idroid_win_readlinkat(int dirfd, const char* path, char* buf, size_t bufsiz);
int idroid_win_chmod(const char* path, uint32_t mode);
int idroid_win_fchmod(int fd, uint32_t mode);
int idroid_win_fchmodat(int dirfd, const char* path, uint32_t mode, int flags);
int idroid_win_chown(const char* path, uint32_t owner, uint32_t group);
int idroid_win_fchown(int fd, uint32_t owner, uint32_t group);
int idroid_win_fchownat(int dirfd, const char* path, uint32_t owner, uint32_t group, int flags);
int idroid_win_utimensat(int dirfd, const char* path, const struct timespec times[2], int flags);
int idroid_win_futimens(int fd, const struct timespec times[2]);
int idroid_win_chdir(const char* path);
int idroid_win_fchdir(int fd);
char* idroid_win_getcwd(char* buf, size_t size);
char* idroid_win_realpath(const char* path, char* resolved);
uint32_t idroid_win_umask(uint32_t mask);
int idroid_win_isatty(int fd);
intptr_t idroid_win_getdents64(int fd, void* dirp, size_t count);
struct idroid_DIR* idroid_win_opendir(const char* name);
struct idroid_DIR* idroid_win_fdopendir(int fd);
struct idroid_dirent* idroid_win_readdir(struct idroid_DIR* dirp);
int idroid_win_closedir(struct idroid_DIR* dirp);
void idroid_win_rewinddir(struct idroid_DIR* dirp);

// Extended attributes (win_fs.cpp — NTFS ADS backed)
intptr_t idroid_win_getxattr(const char* path, const char* name, void* value, size_t size);
intptr_t idroid_win_lgetxattr(const char* path, const char* name, void* value, size_t size);
intptr_t idroid_win_fgetxattr(int fd, const char* name, void* value, size_t size);
int idroid_win_setxattr(const char* path, const char* name, const void* value, size_t size, int flags);
int idroid_win_lsetxattr(const char* path, const char* name, const void* value, size_t size, int flags);
int idroid_win_fsetxattr(int fd, const char* name, const void* value, size_t size, int flags);
int idroid_win_removexattr(const char* path, const char* name);
int idroid_win_lremovexattr(const char* path, const char* name);
int idroid_win_fremovexattr(int fd, const char* name);
intptr_t idroid_win_listxattr(const char* path, char* list, size_t size);
intptr_t idroid_win_llistxattr(const char* path, char* list, size_t size);
intptr_t idroid_win_flistxattr(int fd, char* list, size_t size);

// Virtual memory (win_vm.cpp)
void* idroid_win_mmap(void* addr, size_t len, int prot, int flags, int fd, int64_t offset);
int idroid_win_munmap(void* addr, size_t len);
int idroid_win_mprotect(void* addr, size_t len, int prot);
int idroid_win_madvise(void* addr, size_t len, int advice);
void* idroid_win_mremap(void* old_addr, size_t old_size, size_t new_size, int flags, ...);
int idroid_win_msync(void* addr, size_t len, int flags);
int idroid_win_mlock(const void* addr, size_t len);
int idroid_win_munlock(const void* addr, size_t len);
int idroid_win_mincore(void* addr, size_t len, unsigned char* vec);
int idroid_win_memfd_create(const char* name, unsigned int flags);
int idroid_win_wrap_section(void* section_handle, uint64_t size);

// Networking (win_net.cpp)
int idroid_win_socket(int domain, int type, int protocol);
int idroid_win_socketpair(int domain, int type, int protocol, int sv[2]);
int idroid_win_bind(int fd, const void* addr, uint32_t addrlen);
int idroid_win_listen(int fd, int backlog);
int idroid_win_accept(int fd, void* addr, uint32_t* addrlen);
int idroid_win_accept4(int fd, void* addr, uint32_t* addrlen, int flags);
int idroid_win_connect(int fd, const void* addr, uint32_t addrlen);
intptr_t idroid_win_send(int fd, const void* buf, size_t len, int flags);
intptr_t idroid_win_recv(int fd, void* buf, size_t len, int flags);
intptr_t idroid_win_sendto(int fd, const void* buf, size_t len, int flags, const void* dest, uint32_t addrlen);
intptr_t idroid_win_recvfrom(int fd, void* buf, size_t len, int flags, void* src, uint32_t* addrlen);
intptr_t idroid_win_sendmsg(int fd, const struct idroid_msghdr* msg, int flags);
intptr_t idroid_win_recvmsg(int fd, struct idroid_msghdr* msg, int flags);
int idroid_win_setsockopt(int fd, int level, int optname, const void* optval, uint32_t optlen);
int idroid_win_getsockopt(int fd, int level, int optname, void* optval, uint32_t* optlen);
int idroid_win_getsockname(int fd, void* addr, uint32_t* addrlen);
int idroid_win_getpeername(int fd, void* addr, uint32_t* addrlen);
int idroid_win_shutdown(int fd, int how);
int idroid_win_inet_pton(int af, const char* src, void* dst);
const char* idroid_win_inet_ntop(int af, const void* src, char* dst, uint32_t size);
int idroid_win_getifaddrs(struct idroid_ifaddrs** ifap);
void idroid_win_freeifaddrs(struct idroid_ifaddrs* ifa);
unsigned int idroid_win_if_nametoindex(const char* ifname);
char* idroid_win_if_indextoname(unsigned int ifindex, char* ifname);

// Polling / Event / Timer / Inotify (win_event.cpp)
int idroid_win_poll(struct idroid_pollfd* fds, unsigned long nfds, int timeout_ms);
int idroid_win_epoll_create1(int flags);
int idroid_win_epoll_ctl(int epfd, int op, int fd, struct idroid_epoll_event* event);
int idroid_win_epoll_wait(int epfd, struct idroid_epoll_event* events, int maxevents, int timeout_ms);
int idroid_win_eventfd(unsigned int initval, int flags);
int idroid_win_timerfd_create(int clockid, int flags);
int idroid_win_timerfd_settime(int fd, int flags, const struct idroid_itimerspec* new_value,
                               struct idroid_itimerspec* old_value);
int idroid_win_timerfd_gettime(int fd, struct idroid_itimerspec* curr_value);
int idroid_win_inotify_init1(int flags);
int idroid_win_inotify_add_watch(int fd, const char* pathname, uint32_t mask);
int idroid_win_inotify_rm_watch(int fd, int wd);

// Process / System / Clock / Signals / Syscall bridge (win_thread.cpp)
int idroid_win_getpid(void);
int idroid_win_getppid(void);
int idroid_win_gettid(void);
uint32_t idroid_win_getuid(void);
uint32_t idroid_win_geteuid(void);
uint32_t idroid_win_getgid(void);
uint32_t idroid_win_getegid(void);
int idroid_win_fork(void);
int idroid_win_waitpid(int pid, int* status, int options);
int idroid_win_kill(int pid, int sig);
int idroid_win_pause(void);
unsigned int idroid_win_sleep(unsigned int seconds);
int idroid_win_usleep(unsigned int usec);
int idroid_win_clock_gettime(int clk_id, struct timespec* tp);
int idroid_win_nanosleep(const struct timespec* req, struct timespec* rem);
int idroid_win_getrlimit(int resource, struct idroid_rlimit* rlim);
int idroid_win_setrlimit(int resource, const struct idroid_rlimit* rlim);
int idroid_win_uname(struct idroid_utsname* buf);
int idroid_win_sysinfo(struct idroid_sysinfo* info);
intptr_t idroid_win_getrandom(void* buf, size_t buflen, unsigned int flags);
int idroid_win_prctl(int option, ...);
long idroid_win_sysconf(int name);
int idroid_win_getpriority(int which, uint32_t who);
int idroid_win_setpriority(int which, uint32_t who, int prio);
long idroid_win_syscall(long number, ...);

}  // extern "C"

#endif  // _WIN32
