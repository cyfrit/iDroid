// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <sys/socket.h>
#include "pal/windows/win_posix_api.h"
#ifndef IDROID_WIN_PAL_IMPL
struct ifaddrs {
  struct ifaddrs* ifa_next;
  char* ifa_name;
  unsigned int ifa_flags;
  struct sockaddr* ifa_addr;
  struct sockaddr* ifa_netmask;
  union {
    struct sockaddr* ifu_broadaddr;
    struct sockaddr* ifu_dstaddr;
  } ifa_ifu;
  void* ifa_data;
};
static_assert(sizeof(struct ifaddrs) == sizeof(struct idroid_ifaddrs));
#define ifa_broadaddr ifa_ifu.ifu_broadaddr
#define ifa_dstaddr   ifa_ifu.ifu_dstaddr
inline int getifaddrs(struct ifaddrs** ifap) {
  return idroid_win_getifaddrs(reinterpret_cast<struct idroid_ifaddrs**>(ifap));
}
inline void freeifaddrs(struct ifaddrs* ifa) {
  idroid_win_freeifaddrs(reinterpret_cast<struct idroid_ifaddrs*>(ifa));
}
#endif
