// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <sys/types.h>
#include <sys/uio.h>
#include "pal/windows/win_posix_api.h"

#define AF_UNSPEC   0
#define AF_UNIX     1
#define AF_LOCAL    1
#define AF_INET     2
#define AF_INET6    23
#define AF_NETLINK  16
#define PF_UNSPEC   AF_UNSPEC
#define PF_UNIX     AF_UNIX
#define PF_INET     AF_INET
#define PF_INET6    AF_INET6

#define SOCK_STREAM    1
#define SOCK_DGRAM     2
#define SOCK_RAW       3
#define SOCK_SEQPACKET 5
#define SOCK_NONBLOCK  04000
#define SOCK_CLOEXEC   02000000

#define SOL_SOCKET   1
#define SOL_IP       0
#define SOL_IPV6     41
#define SO_DEBUG     1
#define SO_REUSEADDR 2
#define SO_TYPE      3
#define SO_ERROR     4
#define SO_DONTROUTE 5
#define SO_BROADCAST 6
#define SO_SNDBUF    7
#define SO_RCVBUF    8
#define SO_KEEPALIVE 9
#define SO_OOBINLINE 10
#define SO_LINGER    13
#define SO_REUSEPORT 15
#define SO_PASSCRED  16
#define SO_PEERCRED  17
#define SO_RCVLOWAT  18
#define SO_SNDLOWAT  19
#define SO_RCVTIMEO  20
#define SO_SNDTIMEO  21
#define SO_ACCEPTCONN 30
#define SO_PROTOCOL  38
#define SO_DOMAIN    39
#define SO_TIMESTAMP 29
#define SO_SNDBUFFORCE 32
#define SO_RCVBUFFORCE 33
#define SO_BINDTODEVICE 25

#define SCM_RIGHTS      1
#define SCM_CREDENTIALS 2

#define MSG_OOB       0x01
#define MSG_PEEK      0x02
#define MSG_DONTROUTE 0x04
#define MSG_CTRUNC    0x08
#define MSG_TRUNC     0x20
#define MSG_DONTWAIT  0x40
#define MSG_EOR       0x80
#define MSG_WAITALL   0x100
#define MSG_ERRQUEUE  0x2000
#define MSG_NOSIGNAL  0x4000
#define MSG_CMSG_CLOEXEC 0x40000000

#define SHUT_RD   0
#define SHUT_WR   1
#define SHUT_RDWR 2

#define SOMAXCONN 128

struct sockaddr {
  sa_family_t sa_family;
  char sa_data[14];
};

struct sockaddr_storage {
  sa_family_t ss_family;
  char __ss_pad1[6];
  int64_t __ss_align;
  char __ss_pad2[112];
};

struct linger {
  int l_onoff;
  int l_linger;
};

struct ucred {
  int32_t pid;
  uint32_t uid;
  uint32_t gid;
};

#ifndef IDROID_WIN_PAL_IMPL
#define msghdr  idroid_msghdr
#define cmsghdr idroid_cmsghdr

#define CMSG_ALIGN(len) (((len) + sizeof(size_t) - 1) & ~(sizeof(size_t) - 1))
#define CMSG_SPACE(len) (CMSG_ALIGN(len) + CMSG_ALIGN(sizeof(struct cmsghdr)))
#define CMSG_LEN(len)   (CMSG_ALIGN(sizeof(struct cmsghdr)) + (len))
#define CMSG_DATA(cmsg) ((unsigned char*)(cmsg) + CMSG_ALIGN(sizeof(struct cmsghdr)))
#define CMSG_FIRSTHDR(mhdr) \
  ((mhdr)->msg_controllen >= sizeof(struct cmsghdr) ? (struct cmsghdr*)(mhdr)->msg_control : (struct cmsghdr*)0)
#define CMSG_NXTHDR(mhdr, cmsg) \
  ((cmsg) == 0 ? CMSG_FIRSTHDR(mhdr) : \
   (((unsigned char*)(cmsg) + CMSG_ALIGN((cmsg)->cmsg_len) + sizeof(struct cmsghdr) <= \
     (unsigned char*)(mhdr)->msg_control + (mhdr)->msg_controllen) \
      ? (struct cmsghdr*)((unsigned char*)(cmsg) + CMSG_ALIGN((cmsg)->cmsg_len)) \
      : (struct cmsghdr*)0))

inline int socket(int d, int t, int p) { return idroid_win_socket(d, t, p); }
inline int socketpair(int d, int t, int p, int sv[2]) { return idroid_win_socketpair(d, t, p, sv); }
inline int bind(int fd, const struct sockaddr* a, socklen_t l) { return idroid_win_bind(fd, a, l); }
inline int listen(int fd, int b) { return idroid_win_listen(fd, b); }
inline int accept(int fd, struct sockaddr* a, socklen_t* l) { return idroid_win_accept(fd, a, l); }
inline int accept4(int fd, struct sockaddr* a, socklen_t* l, int f) { return idroid_win_accept4(fd, a, l, f); }
inline int connect(int fd, const struct sockaddr* a, socklen_t l) { return idroid_win_connect(fd, a, l); }
inline intptr_t send(int fd, const void* b, size_t n, int f) { return idroid_win_send(fd, b, n, f); }
inline intptr_t recv(int fd, void* b, size_t n, int f) { return idroid_win_recv(fd, b, n, f); }
inline intptr_t sendto(int fd, const void* b, size_t n, int f, const struct sockaddr* a, socklen_t l) { return idroid_win_sendto(fd, b, n, f, a, l); }
inline intptr_t recvfrom(int fd, void* b, size_t n, int f, struct sockaddr* a, socklen_t* l) { return idroid_win_recvfrom(fd, b, n, f, a, l); }
inline intptr_t sendmsg(int fd, const struct msghdr* m, int f) { return idroid_win_sendmsg(fd, m, f); }
inline intptr_t recvmsg(int fd, struct msghdr* m, int f) { return idroid_win_recvmsg(fd, m, f); }
inline int setsockopt(int fd, int lvl, int opt, const void* v, socklen_t l) { return idroid_win_setsockopt(fd, lvl, opt, v, l); }
inline int getsockopt(int fd, int lvl, int opt, void* v, socklen_t* l) { return idroid_win_getsockopt(fd, lvl, opt, v, l); }
inline int getsockname(int fd, struct sockaddr* a, socklen_t* l) { return idroid_win_getsockname(fd, a, l); }
inline int getpeername(int fd, struct sockaddr* a, socklen_t* l) { return idroid_win_getpeername(fd, a, l); }
inline int shutdown(int fd, int how) { return idroid_win_shutdown(fd, how); }
#endif
