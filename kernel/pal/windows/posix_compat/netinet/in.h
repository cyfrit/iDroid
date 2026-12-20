// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <sys/socket.h>
#include <cstdint>

#define IPPROTO_IP     0
#define IPPROTO_ICMP   1
#define IPPROTO_TCP    6
#define IPPROTO_UDP    17
#define IPPROTO_IPV6   41
#define IPPROTO_ICMPV6 58
#define IPPROTO_RAW    255

#define INADDR_ANY       ((uint32_t)0x00000000)
#define INADDR_LOOPBACK  ((uint32_t)0x7f000001)
#define INADDR_BROADCAST ((uint32_t)0xffffffff)
#define INADDR_NONE      ((uint32_t)0xffffffff)

#define INET_ADDRSTRLEN  16
#define INET6_ADDRSTRLEN 46

#define IP_TOS            1
#define IP_TTL            2
#define IP_HDRINCL        3
#define IP_PKTINFO        8
#define IP_RECVTTL        12
#define IP_RECVTOS        13
#define IP_RECVERR        11
#define IP_MULTICAST_IF   32
#define IP_MULTICAST_TTL  33
#define IP_MULTICAST_LOOP 34
#define IP_ADD_MEMBERSHIP 35
#define IP_DROP_MEMBERSHIP 36

#define IPV6_UNICAST_HOPS   16
#define IPV6_MULTICAST_IF   17
#define IPV6_MULTICAST_HOPS 18
#define IPV6_MULTICAST_LOOP 19
#define IPV6_ADD_MEMBERSHIP 20
#define IPV6_DROP_MEMBERSHIP 21
#define IPV6_JOIN_GROUP     IPV6_ADD_MEMBERSHIP
#define IPV6_LEAVE_GROUP    IPV6_DROP_MEMBERSHIP
#define IPV6_V6ONLY         26
#define IPV6_RECVPKTINFO    49
#define IPV6_PKTINFO        50
#define IPV6_RECVHOPLIMIT   51
#define IPV6_HOPLIMIT       52
#define IPV6_RECVTCLASS     66
#define IPV6_TCLASS         67
#define IPV6_RECVERR        25

struct in_addr { uint32_t s_addr; };
struct in6_addr { uint8_t s6_addr[16]; };

struct sockaddr_in {
  sa_family_t sin_family;
  in_port_t sin_port;
  struct in_addr sin_addr;
  uint8_t sin_zero[8];
};

struct sockaddr_in6 {
  sa_family_t sin6_family;
  in_port_t sin6_port;
  uint32_t sin6_flowinfo;
  struct in6_addr sin6_addr;
  uint32_t sin6_scope_id;
};

struct ip_mreqn { struct in_addr imr_multiaddr; struct in_addr imr_address; int imr_ifindex; };
struct ip_mreq {
  struct in_addr imr_multiaddr;
  struct in_addr imr_interface;
};

struct ipv6_mreq {
  struct in6_addr ipv6mr_multiaddr;
  unsigned int ipv6mr_interface;
};

struct in_pktinfo {
  int ipi_ifindex;
  struct in_addr ipi_spec_dst;
  struct in_addr ipi_addr;
};

struct in6_pktinfo {
  struct in6_addr ipi6_addr;
  unsigned int ipi6_ifindex;
};

inline constexpr struct in6_addr in6addr_any = {{0}};
inline constexpr struct in6_addr in6addr_loopback = {{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1}};

inline bool IN6_IS_ADDR_LOOPBACK(const struct in6_addr* a) {
  for (int i = 0; i < 15; ++i) if (a->s6_addr[i] != 0) return false;
  return a->s6_addr[15] == 1;
}
inline bool IN6_IS_ADDR_V4MAPPED(const struct in6_addr* a) {
  for (int i = 0; i < 10; ++i) if (a->s6_addr[i] != 0) return false;
  return a->s6_addr[10] == 0xff && a->s6_addr[11] == 0xff;
}

inline uint16_t htons(uint16_t x) { return __builtin_bswap16(x); }
inline uint16_t ntohs(uint16_t x) { return __builtin_bswap16(x); }
inline uint32_t htonl(uint32_t x) { return __builtin_bswap32(x); }
inline uint32_t ntohl(uint32_t x) { return __builtin_bswap32(x); }
