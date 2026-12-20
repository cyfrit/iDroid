// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <sys/socket.h>
#include "pal/windows/win_posix_api.h"
#define IFNAMSIZ     16
#define IFF_UP       0x1
#define IFF_BROADCAST 0x2
#define IFF_LOOPBACK 0x8
#define IFF_POINTOPOINT 0x10
#define IFF_RUNNING  0x40
#define IFF_NOARP    0x80
#define IFF_PROMISC  0x100
#define IFF_MULTICAST 0x1000
struct ifreq {
  char ifr_name[IFNAMSIZ];
  union {
    struct sockaddr ifr_addr;
    struct sockaddr ifr_dstaddr;
    struct sockaddr ifr_broadaddr;
    struct sockaddr ifr_netmask;
    struct sockaddr ifr_hwaddr;
    short ifr_flags;
    int ifr_ifindex;
    int ifr_mtu;
  };
};
#ifndef IDROID_WIN_PAL_IMPL
inline unsigned int if_nametoindex(const char* n) { return idroid_win_if_nametoindex(n); }
inline char* if_indextoname(unsigned int i, char* n) { return idroid_win_if_indextoname(i, n); }
#endif
